from __future__ import annotations

import ctypes
from ctypes import LittleEndianStructure, sizeof, c_char
from struct import pack, unpack
from datetime import datetime, timedelta, timezone
from random import randint
from time import gmtime, localtime, time_ns
from beast.beast.DLLs.emu_helpers.reverseLookUps import ReverseLookUps, ReverseLookUpEnum
from beast.beast.DLLs.emu_helpers.sim_values import emuSimVals
from unicorn.x86_const import *
from beast.beast.helper.ctypesUnion import LittleEndianUnion
from beast.beast.helper.emu import EMU
from beast.beast.helper.structHelpers import *
# from beast.beast.peInfo import maps
from unicorn import Uc
import ctypes as C
from typing import Optional, Type
import traceback
import struct
import socket
import ipaddress



# Struct PROCESS_INFORMATION
# Alias Names: _PROCESS_INFORMATION
# Alias Pointer Names: *PPROCESS_INFORMATION, *LPPROCESS_INFORMATION



SIGNED   = {C.c_int8, C.c_int16, C.c_int32, C.c_int64}
UNSIGNED = {C.c_uint8, C.c_uint16, C.c_uint32, C.c_uint64}





class SOCKADDR(C.LittleEndianStructure):
    _fields_ = [("sa_family", C.c_uint16), ("sa_data", C.c_ubyte * 14)]
    types = ["ADDRESS_FAMILY", "BYTE[14]"]
    lookUps = {0: {2: "AF_INET", 23: "AF_INET6"}}


class SOCKADDR_IN(C.LittleEndianStructure):
    _fields_ = [("sin_family", C.c_uint16), ("sin_port", C.c_uint16), ("sin_addr", C.c_ubyte * 4), ("sin_zero", C.c_ubyte * 8)]
    types = ["ADDRESS_FAMILY", "USHORT", "IN_ADDR", "BYTE[8]"]
    lookUps = {0: {2: "AF_INET"}}


class SOCKADDR_IN6(C.LittleEndianStructure):
    _fields_ = [("sin6_family", C.c_uint16), ("sin6_port", C.c_uint16), ("sin6_flowinfo", C.c_uint32), ("sin6_addr", C.c_ubyte * 16), ("sin6_scope_id", C.c_uint32)]
    types = ["ADDRESS_FAMILY", "USHORT", "ULONG", "IN6_ADDR", "ULONG"]
    lookUps = {0: {23: "AF_INET6"}}


class WINSOCK_TIMEVAL(C.LittleEndianStructure):
    _fields_ = [("tv_sec", C.c_int32), ("tv_usec", C.c_int32)]
    types = ["LONG", "LONG"]
    lookUps = {}


def makeSockaddr(host, port=0, flow=0, scope=0):
    address = ipaddress.ip_address(host.split("%", 1)[0])
    if address.version == 4:
        data = struct.pack("<H", 2) + struct.pack(">H", port) + address.packed + bytes(8)
        return SOCKADDR_IN.from_buffer_copy(data)
    if "%" in host and not scope:
        scope = int(host.split("%", 1)[1])
    data = struct.pack("<H", 23) + struct.pack(">HI", port, flow) + address.packed + struct.pack("<I", scope)
    return SOCKADDR_IN6.from_buffer_copy(data)

################## EXCEPTION HANDLING STRUCTURES ##########################################
from unicorn.x86_const import (
    UC_X86_REG_EAX, UC_X86_REG_EBX, UC_X86_REG_ECX, UC_X86_REG_EDX,
    UC_X86_REG_ESI, UC_X86_REG_EDI, UC_X86_REG_ESP, UC_X86_REG_EBP,
    UC_X86_REG_EIP, UC_X86_REG_EFLAGS,
    UC_X86_REG_DR0, UC_X86_REG_DR1, UC_X86_REG_DR2, UC_X86_REG_DR3,
    UC_X86_REG_DR6, UC_X86_REG_DR7,
    UC_X86_REG_RAX, UC_X86_REG_RBX, UC_X86_REG_RCX, UC_X86_REG_RDX,
    UC_X86_REG_RSI, UC_X86_REG_RDI, UC_X86_REG_RSP, UC_X86_REG_RBP,
    UC_X86_REG_RIP,
    UC_X86_REG_R8,  UC_X86_REG_R9,  UC_X86_REG_R10, UC_X86_REG_R11,
    UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15,
    UC_X86_REG_MXCSR,
)

# Struct UNICODE_STRING
# Alias Names: _UNICODE_STRING
# Alias Pointer Names: PUNICODE_STRING

def get_UNICODE_STRING(uc: Uc, address: int, em: EMU):
    if em.arch == 32:
        return UNICODE_STRING.ARCH32.from_buffer_copy(uc.mem_read(address, sizeof(UNICODE_STRING.ARCH32)))
    else:
        return UNICODE_STRING.ARCH64.from_buffer_copy(uc.mem_read(address, sizeof(UNICODE_STRING.ARCH64)))

# Struct Aliases:
# get__UNICODE_STRING = get_UNICODE_STRING

# Struct Pointers:
PUNICODE_STRING_32BIT = POINTER_32BIT
PUNICODE_STRING_64BIT = POINTER_64BIT
class MenuItemInfo32(ctypes.LittleEndianStructure):
    _fields_ = [('cbSize', ctypes.c_uint32), ('fMask', ctypes.c_uint32), ('fType', ctypes.c_uint32), ('fState', ctypes.c_uint32), ('wID', ctypes.c_uint32), ('hSubMenu', ctypes.c_uint32), ('hbmpChecked', ctypes.c_uint32), ('hbmpUnchecked', ctypes.c_uint32), ('dwItemData', ctypes.c_uint32), ('dwTypeData', ctypes.c_uint32), ('cch', ctypes.c_uint32), ('hbmpItem', ctypes.c_uint32)]
    types = ['UINT', 'UINT', 'UINT', 'UINT', 'UINT', 'HMENU', 'HBITMAP', 'HBITMAP', 'ULONG_PTR', 'LPVOID', 'UINT', 'HBITMAP']
    lookUps = {}


class PaintState32(ctypes.LittleEndianStructure):
    _fields_ = [('hdc', ctypes.c_uint32), ('fErase', ctypes.c_uint32), ('left', ctypes.c_int32), ('top', ctypes.c_int32), ('right', ctypes.c_int32), ('bottom', ctypes.c_int32), ('fRestore', ctypes.c_uint32), ('fIncUpdate', ctypes.c_uint32), ('rgbReserved', ctypes.c_ubyte * 32)]
    types = ['HDC', 'BOOL', 'LONG', 'LONG', 'LONG', 'LONG', 'BOOL', 'BOOL', 'BYTE[32]']
    lookUps = {}
class RasDialPrefixA(ctypes.LittleEndianStructure):
    _pack_ = 4
    _fields_ = [('dwSize', ctypes.c_uint32), ('szEntryName', ctypes.c_char * 257), ('szPhoneNumber', ctypes.c_char * 129)]
    types = ['DWORD', 'CHAR[257]', 'CHAR[129]']
    lookUps = {}


class RasDialPrefixW(ctypes.LittleEndianStructure):
    _pack_ = 4
    _fields_ = [('dwSize', ctypes.c_uint32), ('szEntryName', ctypes.c_uint16 * 257), ('szPhoneNumber', ctypes.c_uint16 * 129)]
    types = ['DWORD', 'WCHAR[257]', 'WCHAR[129]']
    lookUps = {}


class BrushInfo32(ctypes.LittleEndianStructure):
    _fields_ = [('lbStyle', ctypes.c_uint32), ('lbColor', ctypes.c_uint32), ('lbHatch', ctypes.c_uint32)]
    types = ['UINT', 'COLORREF', 'ULONG_PTR']
    lookUps = {}


class SafeArrayHeader32(ctypes.LittleEndianStructure):
    _fields_ = [('cDims', ctypes.c_uint16), ('fFeatures', ctypes.c_uint16), ('cbElements', ctypes.c_uint32), ('cLocks', ctypes.c_uint32), ('pvData', ctypes.c_uint32)]
    types = ['USHORT', 'USHORT', 'ULONG', 'ULONG', 'PVOID']
    lookUps = {}
    
class OpenFileName32(ctypes.LittleEndianStructure):
    _fields_ = [('lStructSize', ctypes.c_uint32), ('hwndOwner', ctypes.c_uint32), ('hInstance', ctypes.c_uint32), ('lpstrFilter', ctypes.c_uint32), ('lpstrCustomFilter', ctypes.c_uint32), ('nMaxCustFilter', ctypes.c_uint32), ('nFilterIndex', ctypes.c_uint32), ('lpstrFile', ctypes.c_uint32), ('nMaxFile', ctypes.c_uint32), ('lpstrFileTitle', ctypes.c_uint32), ('nMaxFileTitle', ctypes.c_uint32), ('lpstrInitialDir', ctypes.c_uint32), ('lpstrTitle', ctypes.c_uint32), ('Flags', ctypes.c_uint32), ('nFileOffset', ctypes.c_uint16), ('nFileExtension', ctypes.c_uint16), ('lpstrDefExt', ctypes.c_uint32), ('lCustData', ctypes.c_uint32), ('lpfnHook', ctypes.c_uint32), ('lpTemplateName', ctypes.c_uint32), ('pvReserved', ctypes.c_uint32), ('dwReserved', ctypes.c_uint32), ('FlagsEx', ctypes.c_uint32)]
    types = ['DWORD', 'HWND', 'HINSTANCE', 'LPCSTR', 'LPSTR', 'DWORD', 'DWORD', 'LPSTR', 'DWORD', 'LPSTR', 'DWORD', 'LPCSTR', 'LPCSTR', 'DWORD', 'WORD', 'WORD', 'LPCSTR', 'LPARAM', 'ULONG_PTR', 'LPCSTR', 'LPVOID', 'DWORD', 'DWORD']
    lookUps = {}


class OpenFileName64(ctypes.LittleEndianStructure):
    _fields_ = [('lStructSize', ctypes.c_uint32), ('hwndOwner', ctypes.c_uint64), ('hInstance', ctypes.c_uint64), ('lpstrFilter', ctypes.c_uint64), ('lpstrCustomFilter', ctypes.c_uint64), ('nMaxCustFilter', ctypes.c_uint32), ('nFilterIndex', ctypes.c_uint32), ('lpstrFile', ctypes.c_uint64), ('nMaxFile', ctypes.c_uint32), ('lpstrFileTitle', ctypes.c_uint64), ('nMaxFileTitle', ctypes.c_uint32), ('lpstrInitialDir', ctypes.c_uint64), ('lpstrTitle', ctypes.c_uint64), ('Flags', ctypes.c_uint32), ('nFileOffset', ctypes.c_uint16), ('nFileExtension', ctypes.c_uint16), ('lpstrDefExt', ctypes.c_uint64), ('lCustData', ctypes.c_uint64), ('lpfnHook', ctypes.c_uint64), ('lpTemplateName', ctypes.c_uint64), ('pvReserved', ctypes.c_uint64), ('dwReserved', ctypes.c_uint32), ('FlagsEx', ctypes.c_uint32)]
    types = ['DWORD', 'HWND', 'HINSTANCE', 'LPCSTR', 'LPSTR', 'DWORD', 'DWORD', 'LPSTR', 'DWORD', 'LPSTR', 'DWORD', 'LPCSTR', 'LPCSTR', 'DWORD', 'WORD', 'WORD', 'LPCSTR', 'LPARAM', 'ULONG_PTR', 'LPCSTR', 'LPVOID', 'DWORD', 'DWORD']
    lookUps = {}


class AutomationVariant32(ctypes.LittleEndianStructure):
    _fields_ = [('vt', ctypes.c_uint16), ('reserved1', ctypes.c_uint16), ('reserved2', ctypes.c_uint16), ('reserved3', ctypes.c_uint16), ('value', ctypes.c_ubyte * 8)]
    types = ['VARTYPE', 'WORD', 'WORD', 'WORD', 'BYTE[8]']
    lookUps = {}


class MenuItemInfo64(ctypes.LittleEndianStructure):
    _fields_ = [('cbSize', ctypes.c_uint32), ('fMask', ctypes.c_uint32), ('fType', ctypes.c_uint32), ('fState', ctypes.c_uint32), ('wID', ctypes.c_uint32), ('hSubMenu', ctypes.c_uint64), ('hbmpChecked', ctypes.c_uint64), ('hbmpUnchecked', ctypes.c_uint64), ('dwItemData', ctypes.c_uint64), ('dwTypeData', ctypes.c_uint64), ('cch', ctypes.c_uint32), ('hbmpItem', ctypes.c_uint64)]
    types = ['UINT', 'UINT', 'UINT', 'UINT', 'UINT', 'HMENU', 'HBITMAP', 'HBITMAP', 'ULONG_PTR', 'LPVOID', 'UINT', 'HBITMAP']
    lookUps = {}


class PaintState64(ctypes.LittleEndianStructure):
    _fields_ = [('hdc', ctypes.c_uint64), ('fErase', ctypes.c_uint32), ('left', ctypes.c_int32), ('top', ctypes.c_int32), ('right', ctypes.c_int32), ('bottom', ctypes.c_int32), ('fRestore', ctypes.c_uint32), ('fIncUpdate', ctypes.c_uint32), ('rgbReserved', ctypes.c_ubyte * 32)]
    types = ['HDC', 'BOOL', 'LONG', 'LONG', 'LONG', 'LONG', 'BOOL', 'BOOL', 'BYTE[32]']
    lookUps = {}


class BrushInfo64(ctypes.LittleEndianStructure):
    _fields_ = [('lbStyle', ctypes.c_uint32), ('lbColor', ctypes.c_uint32), ('lbHatch', ctypes.c_uint64)]
    types = ['UINT', 'COLORREF', 'ULONG_PTR']
    lookUps = {}


class SafeArrayHeader64(ctypes.LittleEndianStructure):
    _fields_ = [('cDims', ctypes.c_uint16), ('fFeatures', ctypes.c_uint16), ('cbElements', ctypes.c_uint32), ('cLocks', ctypes.c_uint32), ('pvData', ctypes.c_uint64)]
    types = ['USHORT', 'USHORT', 'ULONG', 'ULONG', 'PVOID']
    lookUps = {}


class AutomationVariant64(ctypes.LittleEndianStructure):
    _fields_ = [('vt', ctypes.c_uint16), ('reserved1', ctypes.c_uint16), ('reserved2', ctypes.c_uint16), ('reserved3', ctypes.c_uint16), ('value', ctypes.c_ubyte * 16)]
    types = ['VARTYPE', 'WORD', 'WORD', 'WORD', 'BYTE[16]']
    lookUps = {}


class PenInfo(ctypes.LittleEndianStructure):
    _fields_ = [('lopnStyle', ctypes.c_uint32), ('width', ctypes.c_int32), ('height', ctypes.c_int32), ('lopnColor', ctypes.c_uint32)]
    types = ['UINT', 'LONG', 'LONG', 'COLORREF']
    lookUps = {}


class SafeArrayBound(ctypes.LittleEndianStructure):
    _fields_ = [('cElements', ctypes.c_uint32), ('lLbound', ctypes.c_int32)]
    types = ['ULONG', 'LONG']
    lookUps = {}

class UNICODE_STRING:

    class ARCH32(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['USHORT', 'USHORT', 'PWSTR']
        lookUps = {}

        # Struct Members
        Length: USHORT
        MaximumLength: USHORT
        Buffer: PWSTR_32BIT

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))

    class ARCH64(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['USHORT', 'USHORT', 'PWSTR']
        lookUps = {}

        # Struct Members
        Length: USHORT
        MaximumLength: USHORT
        Buffer: PWSTR_64BIT

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))

# Struct STRING
# Alias Names: _STRING
# Alias Pointer Names:

def get_STRING(uc: Uc, address: int, em: EMU):
    if em.arch == 32:
        return STRING.ARCH32.from_buffer_copy(uc.mem_read(address, sizeof(STRING.ARCH32)))
    else:
        return STRING.ARCH64.from_buffer_copy(uc.mem_read(address, sizeof(STRING.ARCH64)))

# Struct Aliases:
# get__STRING = get_STRING

class STRING:

    class ARCH32(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['USHORT', 'USHORT', 'PCHAR']
        lookUps = {}

        # Struct Members
        Length: USHORT
        MaximumLength: USHORT
        Buffer: PCHAR_32BIT

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))

    class ARCH64(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['USHORT', 'USHORT', 'PCHAR']
        lookUps = {}

        # Struct Members
        Length: USHORT
        MaximumLength: USHORT
        Buffer: PCHAR_64BIT

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))



# ============================================================
# BITMAPs
# ============================================================

class COLORREF(DWORD):
    
    @property
    def red(self) -> int:
        return self.value & 0xFF

    @red.setter
    def red(self, value: int):
        self.value = (self.value & 0xFFFFFF00) | (value & 0xFF)

    @property
    def green(self) -> int:
        return (self.value >> 8) & 0xFF

    @green.setter
    def green(self, value: int):
        self.value = (self.value & 0xFFFF00FF) | ((value & 0xFF) << 8)

    @property
    def blue(self) -> int:
        return (self.value >> 16) & 0xFF

    @blue.setter
    def blue(self, value: int):
        self.value = (self.value & 0xFF00FFFF) | ((value & 0xFF) << 16)

    @classmethod
    def rgb(cls, red: int, green: int, blue: int) -> Self:
        color = cls()
        color.red   = red
        color.green = green
        color.blue  = blue
        return color

class RGBQUAD(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
    types = ['BYTE', 'BYTE', 'BYTE', 'BYTE']
    lookUps = {}

    rgbBlue:     UBYTE
    rgbGreen:    UBYTE
    rgbRed:      UBYTE
    rgbReserved: UBYTE

    def __int__(self) -> int:
        return (self.rgbRed << 16) | (self.rgbGreen << 8) | (self.rgbBlue)

    def __str__(self):
        hex_rep = (hex(self.__int__())[2:]).zfill(6)
        return "#" + hex_rep

    def __repr__(self):
        return self.__str__()

RGBQUAD.vgaPalette = [
    RGBQUAD(rgbRed=0x00, rgbGreen=0x00, rgbBlue=0x00),
	RGBQUAD(rgbRed=0x00, rgbGreen=0x00, rgbBlue=0xaa),
	RGBQUAD(rgbRed=0x00, rgbGreen=0xaa, rgbBlue=0x00),
	RGBQUAD(rgbRed=0x00, rgbGreen=0xaa, rgbBlue=0xaa),
	RGBQUAD(rgbRed=0xaa, rgbGreen=0x00, rgbBlue=0x00),
	RGBQUAD(rgbRed=0xaa, rgbGreen=0x00, rgbBlue=0xaa),
	RGBQUAD(rgbRed=0xaa, rgbGreen=0x55, rgbBlue=0x00),
	RGBQUAD(rgbRed=0xaa, rgbGreen=0xaa, rgbBlue=0xaa),
	RGBQUAD(rgbRed=0x55, rgbGreen=0x55, rgbBlue=0x55),
	RGBQUAD(rgbRed=0x55, rgbGreen=0x55, rgbBlue=0xff),
	RGBQUAD(rgbRed=0x55, rgbGreen=0xff, rgbBlue=0x55),
	RGBQUAD(rgbRed=0x55, rgbGreen=0xff, rgbBlue=0xff),
	RGBQUAD(rgbRed=0xff, rgbGreen=0x55, rgbBlue=0x55),
	RGBQUAD(rgbRed=0xff, rgbGreen=0x55, rgbBlue=0xff),
	RGBQUAD(rgbRed=0xff, rgbGreen=0xff, rgbBlue=0x55),
	RGBQUAD(rgbRed=0xff, rgbGreen=0xff, rgbBlue=0xff),
	RGBQUAD(rgbRed=0x00, rgbGreen=0x00, rgbBlue=0x00),
	RGBQUAD(rgbRed=0x14, rgbGreen=0x14, rgbBlue=0x14),
	RGBQUAD(rgbRed=0x20, rgbGreen=0x20, rgbBlue=0x20),
	RGBQUAD(rgbRed=0x2c, rgbGreen=0x2c, rgbBlue=0x2c),
	RGBQUAD(rgbRed=0x38, rgbGreen=0x38, rgbBlue=0x38),
	RGBQUAD(rgbRed=0x45, rgbGreen=0x45, rgbBlue=0x45),
	RGBQUAD(rgbRed=0x51, rgbGreen=0x51, rgbBlue=0x51),
	RGBQUAD(rgbRed=0x61, rgbGreen=0x61, rgbBlue=0x61),
	RGBQUAD(rgbRed=0x71, rgbGreen=0x71, rgbBlue=0x71),
	RGBQUAD(rgbRed=0x82, rgbGreen=0x82, rgbBlue=0x82),
	RGBQUAD(rgbRed=0x92, rgbGreen=0x92, rgbBlue=0x92),
	RGBQUAD(rgbRed=0xa2, rgbGreen=0xa2, rgbBlue=0xa2),
	RGBQUAD(rgbRed=0xb6, rgbGreen=0xb6, rgbBlue=0xb6),
	RGBQUAD(rgbRed=0xcb, rgbGreen=0xcb, rgbBlue=0xcb),
	RGBQUAD(rgbRed=0xe3, rgbGreen=0xe3, rgbBlue=0xe3),
	RGBQUAD(rgbRed=0xff, rgbGreen=0xff, rgbBlue=0xff),
	RGBQUAD(rgbRed=0x00, rgbGreen=0x00, rgbBlue=0xff),
	RGBQUAD(rgbRed=0x41, rgbGreen=0x00, rgbBlue=0xff),
	RGBQUAD(rgbRed=0x7d, rgbGreen=0x00, rgbBlue=0xff),
	RGBQUAD(rgbRed=0xbe, rgbGreen=0x00, rgbBlue=0xff),
	RGBQUAD(rgbRed=0xff, rgbGreen=0x00, rgbBlue=0xff),
	RGBQUAD(rgbRed=0xff, rgbGreen=0x00, rgbBlue=0xbe),
	RGBQUAD(rgbRed=0xff, rgbGreen=0x00, rgbBlue=0x7d),
	RGBQUAD(rgbRed=0xff, rgbGreen=0x00, rgbBlue=0x41),
	RGBQUAD(rgbRed=0xff, rgbGreen=0x00, rgbBlue=0x00),
	RGBQUAD(rgbRed=0xff, rgbGreen=0x41, rgbBlue=0x00),
	RGBQUAD(rgbRed=0xff, rgbGreen=0x7d, rgbBlue=0x00),
	RGBQUAD(rgbRed=0xff, rgbGreen=0xbe, rgbBlue=0x00),
	RGBQUAD(rgbRed=0xff, rgbGreen=0xff, rgbBlue=0x00),
	RGBQUAD(rgbRed=0xbe, rgbGreen=0xff, rgbBlue=0x00),
	RGBQUAD(rgbRed=0x7d, rgbGreen=0xff, rgbBlue=0x00),
	RGBQUAD(rgbRed=0x41, rgbGreen=0xff, rgbBlue=0x00),
	RGBQUAD(rgbRed=0x00, rgbGreen=0xff, rgbBlue=0x00),
	RGBQUAD(rgbRed=0x00, rgbGreen=0xff, rgbBlue=0x41),
	RGBQUAD(rgbRed=0x00, rgbGreen=0xff, rgbBlue=0x7d),
	RGBQUAD(rgbRed=0x00, rgbGreen=0xff, rgbBlue=0xbe),
	RGBQUAD(rgbRed=0x00, rgbGreen=0xff, rgbBlue=0xff),
	RGBQUAD(rgbRed=0x00, rgbGreen=0xbe, rgbBlue=0xff),
	RGBQUAD(rgbRed=0x00, rgbGreen=0x7d, rgbBlue=0xff),
	RGBQUAD(rgbRed=0x00, rgbGreen=0x41, rgbBlue=0xff),
	RGBQUAD(rgbRed=0x7d, rgbGreen=0x7d, rgbBlue=0xff),
	RGBQUAD(rgbRed=0x9e, rgbGreen=0x7d, rgbBlue=0xff),
	RGBQUAD(rgbRed=0xbe, rgbGreen=0x7d, rgbBlue=0xff),
	RGBQUAD(rgbRed=0xdf, rgbGreen=0x7d, rgbBlue=0xff),
	RGBQUAD(rgbRed=0xff, rgbGreen=0x7d, rgbBlue=0xff),
	RGBQUAD(rgbRed=0xff, rgbGreen=0x7d, rgbBlue=0xdf),
	RGBQUAD(rgbRed=0xff, rgbGreen=0x7d, rgbBlue=0xbe),
	RGBQUAD(rgbRed=0xff, rgbGreen=0x7d, rgbBlue=0x9e),
	RGBQUAD(rgbRed=0xff, rgbGreen=0x7d, rgbBlue=0x7d),
	RGBQUAD(rgbRed=0xff, rgbGreen=0x9e, rgbBlue=0x7d),
	RGBQUAD(rgbRed=0xff, rgbGreen=0xbe, rgbBlue=0x7d),
	RGBQUAD(rgbRed=0xff, rgbGreen=0xdf, rgbBlue=0x7d),
	RGBQUAD(rgbRed=0xff, rgbGreen=0xff, rgbBlue=0x7d),
	RGBQUAD(rgbRed=0xdf, rgbGreen=0xff, rgbBlue=0x7d),
	RGBQUAD(rgbRed=0xbe, rgbGreen=0xff, rgbBlue=0x7d),
	RGBQUAD(rgbRed=0x9e, rgbGreen=0xff, rgbBlue=0x7d),
	RGBQUAD(rgbRed=0x7d, rgbGreen=0xff, rgbBlue=0x7d),
	RGBQUAD(rgbRed=0x7d, rgbGreen=0xff, rgbBlue=0x9e),
	RGBQUAD(rgbRed=0x7d, rgbGreen=0xff, rgbBlue=0xbe),
	RGBQUAD(rgbRed=0x7d, rgbGreen=0xff, rgbBlue=0xdf),
	RGBQUAD(rgbRed=0x7d, rgbGreen=0xff, rgbBlue=0xff),
	RGBQUAD(rgbRed=0x7d, rgbGreen=0xdf, rgbBlue=0xff),
	RGBQUAD(rgbRed=0x7d, rgbGreen=0xbe, rgbBlue=0xff),
	RGBQUAD(rgbRed=0x7d, rgbGreen=0x9e, rgbBlue=0xff),
	RGBQUAD(rgbRed=0xb6, rgbGreen=0xb6, rgbBlue=0xff),
	RGBQUAD(rgbRed=0xc7, rgbGreen=0xb6, rgbBlue=0xff),
	RGBQUAD(rgbRed=0xdb, rgbGreen=0xb6, rgbBlue=0xff),
	RGBQUAD(rgbRed=0xeb, rgbGreen=0xb6, rgbBlue=0xff),
	RGBQUAD(rgbRed=0xff, rgbGreen=0xb6, rgbBlue=0xff),
	RGBQUAD(rgbRed=0xff, rgbGreen=0xb6, rgbBlue=0xeb),
	RGBQUAD(rgbRed=0xff, rgbGreen=0xb6, rgbBlue=0xdb),
	RGBQUAD(rgbRed=0xff, rgbGreen=0xb6, rgbBlue=0xc7),
	RGBQUAD(rgbRed=0xff, rgbGreen=0xb6, rgbBlue=0xb6),
	RGBQUAD(rgbRed=0xff, rgbGreen=0xc7, rgbBlue=0xb6),
	RGBQUAD(rgbRed=0xff, rgbGreen=0xdb, rgbBlue=0xb6),
	RGBQUAD(rgbRed=0xff, rgbGreen=0xeb, rgbBlue=0xb6),
	RGBQUAD(rgbRed=0xff, rgbGreen=0xff, rgbBlue=0xb6),
	RGBQUAD(rgbRed=0xeb, rgbGreen=0xff, rgbBlue=0xb6),
	RGBQUAD(rgbRed=0xdb, rgbGreen=0xff, rgbBlue=0xb6),
	RGBQUAD(rgbRed=0xc7, rgbGreen=0xff, rgbBlue=0xb6),
	RGBQUAD(rgbRed=0xb6, rgbGreen=0xff, rgbBlue=0xb6),
	RGBQUAD(rgbRed=0xb6, rgbGreen=0xff, rgbBlue=0xc7),
	RGBQUAD(rgbRed=0xb6, rgbGreen=0xff, rgbBlue=0xdb),
	RGBQUAD(rgbRed=0xb6, rgbGreen=0xff, rgbBlue=0xeb),
	RGBQUAD(rgbRed=0xb6, rgbGreen=0xff, rgbBlue=0xff),
	RGBQUAD(rgbRed=0xb6, rgbGreen=0xeb, rgbBlue=0xff),
	RGBQUAD(rgbRed=0xb6, rgbGreen=0xdb, rgbBlue=0xff),
	RGBQUAD(rgbRed=0xb6, rgbGreen=0xc7, rgbBlue=0xff),
	RGBQUAD(rgbRed=0x00, rgbGreen=0x00, rgbBlue=0x71),
	RGBQUAD(rgbRed=0x1c, rgbGreen=0x00, rgbBlue=0x71),
	RGBQUAD(rgbRed=0x38, rgbGreen=0x00, rgbBlue=0x71),
	RGBQUAD(rgbRed=0x55, rgbGreen=0x00, rgbBlue=0x71),
	RGBQUAD(rgbRed=0x71, rgbGreen=0x00, rgbBlue=0x71),
	RGBQUAD(rgbRed=0x71, rgbGreen=0x00, rgbBlue=0x55),
	RGBQUAD(rgbRed=0x71, rgbGreen=0x00, rgbBlue=0x38),
	RGBQUAD(rgbRed=0x71, rgbGreen=0x00, rgbBlue=0x1c),
	RGBQUAD(rgbRed=0x71, rgbGreen=0x00, rgbBlue=0x00),
	RGBQUAD(rgbRed=0x71, rgbGreen=0x1c, rgbBlue=0x00),
	RGBQUAD(rgbRed=0x71, rgbGreen=0x38, rgbBlue=0x00),
	RGBQUAD(rgbRed=0x71, rgbGreen=0x55, rgbBlue=0x00),
	RGBQUAD(rgbRed=0x71, rgbGreen=0x71, rgbBlue=0x00),
	RGBQUAD(rgbRed=0x55, rgbGreen=0x71, rgbBlue=0x00),
	RGBQUAD(rgbRed=0x38, rgbGreen=0x71, rgbBlue=0x00),
	RGBQUAD(rgbRed=0x1c, rgbGreen=0x71, rgbBlue=0x00),
	RGBQUAD(rgbRed=0x00, rgbGreen=0x71, rgbBlue=0x00),
	RGBQUAD(rgbRed=0x00, rgbGreen=0x71, rgbBlue=0x1c),
	RGBQUAD(rgbRed=0x00, rgbGreen=0x71, rgbBlue=0x38),
	RGBQUAD(rgbRed=0x00, rgbGreen=0x71, rgbBlue=0x55),
	RGBQUAD(rgbRed=0x00, rgbGreen=0x71, rgbBlue=0x71),
	RGBQUAD(rgbRed=0x00, rgbGreen=0x55, rgbBlue=0x71),
	RGBQUAD(rgbRed=0x00, rgbGreen=0x38, rgbBlue=0x71),
	RGBQUAD(rgbRed=0x00, rgbGreen=0x1c, rgbBlue=0x71),
	RGBQUAD(rgbRed=0x38, rgbGreen=0x38, rgbBlue=0x71),
	RGBQUAD(rgbRed=0x45, rgbGreen=0x38, rgbBlue=0x71),
	RGBQUAD(rgbRed=0x55, rgbGreen=0x38, rgbBlue=0x71),
	RGBQUAD(rgbRed=0x61, rgbGreen=0x38, rgbBlue=0x71),
	RGBQUAD(rgbRed=0x71, rgbGreen=0x38, rgbBlue=0x71),
	RGBQUAD(rgbRed=0x71, rgbGreen=0x38, rgbBlue=0x61),
	RGBQUAD(rgbRed=0x71, rgbGreen=0x38, rgbBlue=0x55),
	RGBQUAD(rgbRed=0x71, rgbGreen=0x38, rgbBlue=0x45),
	RGBQUAD(rgbRed=0x71, rgbGreen=0x38, rgbBlue=0x38),
	RGBQUAD(rgbRed=0x71, rgbGreen=0x45, rgbBlue=0x38),
	RGBQUAD(rgbRed=0x71, rgbGreen=0x55, rgbBlue=0x38),
	RGBQUAD(rgbRed=0x71, rgbGreen=0x61, rgbBlue=0x38),
	RGBQUAD(rgbRed=0x71, rgbGreen=0x71, rgbBlue=0x38),
	RGBQUAD(rgbRed=0x61, rgbGreen=0x71, rgbBlue=0x38),
	RGBQUAD(rgbRed=0x55, rgbGreen=0x71, rgbBlue=0x38),
	RGBQUAD(rgbRed=0x45, rgbGreen=0x71, rgbBlue=0x38),
	RGBQUAD(rgbRed=0x38, rgbGreen=0x71, rgbBlue=0x38),
	RGBQUAD(rgbRed=0x38, rgbGreen=0x71, rgbBlue=0x45),
	RGBQUAD(rgbRed=0x38, rgbGreen=0x71, rgbBlue=0x55),
	RGBQUAD(rgbRed=0x38, rgbGreen=0x71, rgbBlue=0x61),
	RGBQUAD(rgbRed=0x38, rgbGreen=0x71, rgbBlue=0x71),
	RGBQUAD(rgbRed=0x38, rgbGreen=0x61, rgbBlue=0x71),
	RGBQUAD(rgbRed=0x38, rgbGreen=0x55, rgbBlue=0x71),
	RGBQUAD(rgbRed=0x38, rgbGreen=0x45, rgbBlue=0x71),
	RGBQUAD(rgbRed=0x51, rgbGreen=0x51, rgbBlue=0x71),
	RGBQUAD(rgbRed=0x59, rgbGreen=0x51, rgbBlue=0x71),
	RGBQUAD(rgbRed=0x61, rgbGreen=0x51, rgbBlue=0x71),
	RGBQUAD(rgbRed=0x69, rgbGreen=0x51, rgbBlue=0x71),
	RGBQUAD(rgbRed=0x71, rgbGreen=0x51, rgbBlue=0x71),
	RGBQUAD(rgbRed=0x71, rgbGreen=0x51, rgbBlue=0x69),
	RGBQUAD(rgbRed=0x71, rgbGreen=0x51, rgbBlue=0x61),
	RGBQUAD(rgbRed=0x71, rgbGreen=0x51, rgbBlue=0x59),
	RGBQUAD(rgbRed=0x71, rgbGreen=0x51, rgbBlue=0x51),
	RGBQUAD(rgbRed=0x71, rgbGreen=0x59, rgbBlue=0x51),
	RGBQUAD(rgbRed=0x71, rgbGreen=0x61, rgbBlue=0x51),
	RGBQUAD(rgbRed=0x71, rgbGreen=0x69, rgbBlue=0x51),
	RGBQUAD(rgbRed=0x71, rgbGreen=0x71, rgbBlue=0x51),
	RGBQUAD(rgbRed=0x69, rgbGreen=0x71, rgbBlue=0x51),
	RGBQUAD(rgbRed=0x61, rgbGreen=0x71, rgbBlue=0x51),
	RGBQUAD(rgbRed=0x59, rgbGreen=0x71, rgbBlue=0x51),
	RGBQUAD(rgbRed=0x51, rgbGreen=0x71, rgbBlue=0x51),
	RGBQUAD(rgbRed=0x51, rgbGreen=0x71, rgbBlue=0x59),
	RGBQUAD(rgbRed=0x51, rgbGreen=0x71, rgbBlue=0x61),
	RGBQUAD(rgbRed=0x51, rgbGreen=0x71, rgbBlue=0x69),
	RGBQUAD(rgbRed=0x51, rgbGreen=0x71, rgbBlue=0x71),
	RGBQUAD(rgbRed=0x51, rgbGreen=0x69, rgbBlue=0x71),
	RGBQUAD(rgbRed=0x51, rgbGreen=0x61, rgbBlue=0x71),
	RGBQUAD(rgbRed=0x51, rgbGreen=0x59, rgbBlue=0x71),
	RGBQUAD(rgbRed=0x00, rgbGreen=0x00, rgbBlue=0x41),
	RGBQUAD(rgbRed=0x10, rgbGreen=0x00, rgbBlue=0x41),
	RGBQUAD(rgbRed=0x20, rgbGreen=0x00, rgbBlue=0x41),
	RGBQUAD(rgbRed=0x30, rgbGreen=0x00, rgbBlue=0x41),
	RGBQUAD(rgbRed=0x41, rgbGreen=0x00, rgbBlue=0x41),
	RGBQUAD(rgbRed=0x41, rgbGreen=0x00, rgbBlue=0x30),
	RGBQUAD(rgbRed=0x41, rgbGreen=0x00, rgbBlue=0x20),
	RGBQUAD(rgbRed=0x41, rgbGreen=0x00, rgbBlue=0x10),
	RGBQUAD(rgbRed=0x41, rgbGreen=0x00, rgbBlue=0x00),
	RGBQUAD(rgbRed=0x41, rgbGreen=0x10, rgbBlue=0x00),
	RGBQUAD(rgbRed=0x41, rgbGreen=0x20, rgbBlue=0x00),
	RGBQUAD(rgbRed=0x41, rgbGreen=0x30, rgbBlue=0x00),
	RGBQUAD(rgbRed=0x41, rgbGreen=0x41, rgbBlue=0x00),
	RGBQUAD(rgbRed=0x30, rgbGreen=0x41, rgbBlue=0x00),
	RGBQUAD(rgbRed=0x20, rgbGreen=0x41, rgbBlue=0x00),
	RGBQUAD(rgbRed=0x10, rgbGreen=0x41, rgbBlue=0x00),
	RGBQUAD(rgbRed=0x00, rgbGreen=0x41, rgbBlue=0x00),
	RGBQUAD(rgbRed=0x00, rgbGreen=0x41, rgbBlue=0x10),
	RGBQUAD(rgbRed=0x00, rgbGreen=0x41, rgbBlue=0x20),
	RGBQUAD(rgbRed=0x00, rgbGreen=0x41, rgbBlue=0x30),
	RGBQUAD(rgbRed=0x00, rgbGreen=0x41, rgbBlue=0x41),
	RGBQUAD(rgbRed=0x00, rgbGreen=0x30, rgbBlue=0x41),
	RGBQUAD(rgbRed=0x00, rgbGreen=0x20, rgbBlue=0x41),
	RGBQUAD(rgbRed=0x00, rgbGreen=0x10, rgbBlue=0x41),
	RGBQUAD(rgbRed=0x20, rgbGreen=0x20, rgbBlue=0x41),
	RGBQUAD(rgbRed=0x28, rgbGreen=0x20, rgbBlue=0x41),
	RGBQUAD(rgbRed=0x30, rgbGreen=0x20, rgbBlue=0x41),
	RGBQUAD(rgbRed=0x38, rgbGreen=0x20, rgbBlue=0x41),
	RGBQUAD(rgbRed=0x41, rgbGreen=0x20, rgbBlue=0x41),
	RGBQUAD(rgbRed=0x41, rgbGreen=0x20, rgbBlue=0x38),
	RGBQUAD(rgbRed=0x41, rgbGreen=0x20, rgbBlue=0x30),
	RGBQUAD(rgbRed=0x41, rgbGreen=0x20, rgbBlue=0x28),
	RGBQUAD(rgbRed=0x41, rgbGreen=0x20, rgbBlue=0x20),
	RGBQUAD(rgbRed=0x41, rgbGreen=0x28, rgbBlue=0x20),
	RGBQUAD(rgbRed=0x41, rgbGreen=0x30, rgbBlue=0x20),
	RGBQUAD(rgbRed=0x41, rgbGreen=0x38, rgbBlue=0x20),
	RGBQUAD(rgbRed=0x41, rgbGreen=0x41, rgbBlue=0x20),
	RGBQUAD(rgbRed=0x38, rgbGreen=0x41, rgbBlue=0x20),
	RGBQUAD(rgbRed=0x30, rgbGreen=0x41, rgbBlue=0x20),
	RGBQUAD(rgbRed=0x28, rgbGreen=0x41, rgbBlue=0x20),
	RGBQUAD(rgbRed=0x20, rgbGreen=0x41, rgbBlue=0x20),
	RGBQUAD(rgbRed=0x20, rgbGreen=0x41, rgbBlue=0x28),
	RGBQUAD(rgbRed=0x20, rgbGreen=0x41, rgbBlue=0x30),
	RGBQUAD(rgbRed=0x20, rgbGreen=0x41, rgbBlue=0x38),
	RGBQUAD(rgbRed=0x20, rgbGreen=0x41, rgbBlue=0x41),
	RGBQUAD(rgbRed=0x20, rgbGreen=0x38, rgbBlue=0x41),
	RGBQUAD(rgbRed=0x20, rgbGreen=0x30, rgbBlue=0x41),
	RGBQUAD(rgbRed=0x20, rgbGreen=0x28, rgbBlue=0x41),
	RGBQUAD(rgbRed=0x2c, rgbGreen=0x2c, rgbBlue=0x41),
	RGBQUAD(rgbRed=0x30, rgbGreen=0x2c, rgbBlue=0x41),
	RGBQUAD(rgbRed=0x34, rgbGreen=0x2c, rgbBlue=0x41),
	RGBQUAD(rgbRed=0x3c, rgbGreen=0x2c, rgbBlue=0x41),
	RGBQUAD(rgbRed=0x41, rgbGreen=0x2c, rgbBlue=0x41),
	RGBQUAD(rgbRed=0x41, rgbGreen=0x2c, rgbBlue=0x3c),
	RGBQUAD(rgbRed=0x41, rgbGreen=0x2c, rgbBlue=0x34),
	RGBQUAD(rgbRed=0x41, rgbGreen=0x2c, rgbBlue=0x30),
	RGBQUAD(rgbRed=0x41, rgbGreen=0x2c, rgbBlue=0x2c),
	RGBQUAD(rgbRed=0x41, rgbGreen=0x30, rgbBlue=0x2c),
	RGBQUAD(rgbRed=0x41, rgbGreen=0x34, rgbBlue=0x2c),
	RGBQUAD(rgbRed=0x41, rgbGreen=0x3c, rgbBlue=0x2c),
	RGBQUAD(rgbRed=0x41, rgbGreen=0x41, rgbBlue=0x2c),
	RGBQUAD(rgbRed=0x3c, rgbGreen=0x41, rgbBlue=0x2c),
	RGBQUAD(rgbRed=0x34, rgbGreen=0x41, rgbBlue=0x2c),
	RGBQUAD(rgbRed=0x30, rgbGreen=0x41, rgbBlue=0x2c),
	RGBQUAD(rgbRed=0x2c, rgbGreen=0x41, rgbBlue=0x2c),
	RGBQUAD(rgbRed=0x2c, rgbGreen=0x41, rgbBlue=0x30),
	RGBQUAD(rgbRed=0x2c, rgbGreen=0x41, rgbBlue=0x34),
	RGBQUAD(rgbRed=0x2c, rgbGreen=0x41, rgbBlue=0x3c),
	RGBQUAD(rgbRed=0x2c, rgbGreen=0x41, rgbBlue=0x41),
	RGBQUAD(rgbRed=0x2c, rgbGreen=0x3c, rgbBlue=0x41),
	RGBQUAD(rgbRed=0x2c, rgbGreen=0x34, rgbBlue=0x41),
	RGBQUAD(rgbRed=0x2c, rgbGreen=0x30, rgbBlue=0x41),
	RGBQUAD(rgbRed=0x00, rgbGreen=0x00, rgbBlue=0x00),
	RGBQUAD(rgbRed=0x00, rgbGreen=0x00, rgbBlue=0x00),
	RGBQUAD(rgbRed=0x00, rgbGreen=0x00, rgbBlue=0x00),
	RGBQUAD(rgbRed=0x00, rgbGreen=0x00, rgbBlue=0x00),
	RGBQUAD(rgbRed=0x00, rgbGreen=0x00, rgbBlue=0x00),
	RGBQUAD(rgbRed=0x00, rgbGreen=0x00, rgbBlue=0x00),
	RGBQUAD(rgbRed=0x00, rgbGreen=0x00, rgbBlue=0x00),
	RGBQUAD(rgbRed=0x00, rgbGreen=0x00, rgbBlue=0x00),
]

class BITMAPCOREHEADER(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
    types = ['DWORD', 'WORD', 'WORD', 'WORD', 'WORD']
    lookUps = {}
    
    biSize:          DWORD
    biWidth:         WORD
    biHeight:        WORD
    biPlanes:        WORD
    biBitCount:      WORD

class BITMAPINFOHEADER(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
    from .reverseLookUps import ReverseLookUpEnum

    types = ['DWORD', 'LONG', 'LONG', 'WORD', 'WORD', 'DWORD', 'DWORD', 'LONG', 'LONG', 'DWORD', 'DWORD']
    
    class Compression(ReverseLookUpEnum):
        BI_RGB = 0
        BI_RLE8 = 1
        BI_RLE4 = 2
        BI_BITFIELDS = 3
        BI_JPEG = 4
        BI_PNG = 5
    
    lookUps = {5: Compression}
    
    biSize:          DWORD
    biWidth:         LONG
    biHeight:        LONG
    biPlanes:        WORD
    biBitCount:      WORD
    biCompression:   DWORD
    biSizeImage:     DWORD
    biXPelsPerMeter: LONG
    biYPelsPerMeter: LONG
    biClrUsed:       DWORD
    biClrImportant:  DWORD

    @classmethod
    def read(cls, uc: Uc, addr: int):
        return cls.from_buffer_copy(uc.mem_read(addr, sizeof(cls)))

def writeBitmapInfo(self, uc: Uc, address: int) -> None:
    uc.mem_write(address, bytes(self))

def BITMAPINFO(colorCount: int):
    return type('BITMAPINFO', (LittleEndianStructure,), {'_fields_': [('bmiHeader', BITMAPINFOHEADER), ('bmiColors', RGBQUAD * colorCount)], '_pack_': 8, 'types': ['BITMAPINFOHEADER', 'RGBQUAD'], 'lookUps': {}, 'write': writeBitmapInfo})

def BITMAPINFOOld(colorCount: int):
    class BITMAPINFO(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ["BITMAPINFOHEADER", "RGBQUAD"]
        lookUps = {}

        bmiHeader: BITMAPINFOHEADER
        bmiColors: RGBQUAD * colorCount

        def write(self, uc: Uc, address: int) -> None:
            uc.mem_write(address, bytes(self))
    return BITMAPINFO

# ============================================================
# Power Capabilities
# ============================================================

class BATTERY_REPORTING_SCALE(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
    types = ['DWORD', 'DWORD']
    lookUps = {}

    Granularity: DWORD
    Capacity:    DWORD

class SYSTEM_POWER_CAPABILITIES(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
    from .reverseLookUps import ReverseLookUpEnum

    class SYSTEM_POWER_STATE(ReverseLookUpEnum):
        PowerSystemUnspecified = 0
        PowerSystemWorking     = 1
        PowerSystemSleeping1   = 2
        PowerSystemSleeping2   = 3
        PowerSystemSleeping3   = 4
        PowerSystemHibernate   = 5
        PowerSystemShutdown    = 6
        PowerSystemMaximum     = 7

    types = ['BOOLEAN', 'BOOLEAN', 'BOOLEAN', 'BOOLEAN', 'BOOLEAN', 'BOOLEAN', 'BOOLEAN', 'BOOLEAN', 'BOOLEAN', 'BOOLEAN', 'BOOLEAN', 'BOOLEAN', 'BOOLEAN', 'BOOLEAN', 'BOOLEAN', 'BYTE', 'BYTE', 'BOOLEAN', 'BOOLEAN', 'BOOLEAN', 'BOOLEAN', 'BOOLEAN', 'BYTE', 'BOOLEAN', 'BYTE', 'BOOLEAN', 'BOOLEAN', 'BATTERY_REPORTING_SCALE', 'SYSTEM_POWER_STATE', 'SYSTEM_POWER_STATE', 'SYSTEM_POWER_STATE', 'SYSTEM_POWER_STATE', 'SYSTEM_POWER_STATE']
    lookUps = {28: SYSTEM_POWER_STATE, 29: SYSTEM_POWER_STATE, 30: SYSTEM_POWER_STATE, 31: SYSTEM_POWER_STATE, 32: SYSTEM_POWER_STATE}
    
    PowerButtonPresent:        UBYTE
    SleepButtonPresent:        UBYTE
    LidPresent:                UBYTE
    SystemS1:                  UBYTE
    SystemS2:                  UBYTE
    SystemS3:                  UBYTE
    SystemS4:                  UBYTE
    SystemS5:                  UBYTE
    HiberFilePresent:          UBYTE
    FullWake:                  UBYTE
    VideoDimPresent:           UBYTE
    ApmPresent:                UBYTE
    UpsPresent:                UBYTE
    ThermalControl:            UBYTE
    ProcessorThrottle:         UBYTE
    ProcessorMinThrottle:      UBYTE
    ProcessorMaxThrottle:      UBYTE
    FastSystemS4:              UBYTE
    Hiberboot:                 UBYTE
    WakeAlarmPresent:          UBYTE
    AoAc:                      UBYTE
    DiskSpinDown:              UBYTE
    HiberFileType:             UBYTE
    AoAcConnectivitySupported: UBYTE
    spare3:                    UBYTE * 6
    SystemBatteriesPresent:    UBYTE
    BatteriesAreShortTerm:     UBYTE
    BatteryScale:              BATTERY_REPORTING_SCALE * 3
    AcOnLineWake:              DWORD
    SoftLidWake:               DWORD
    RtcWake:                   DWORD
    MinDeviceWakeState:        DWORD
    DefaultLowLatencyWake:     DWORD

    def write(self, uc: Uc, address: int) -> None:
            uc.mem_write(address, bytes(self))

    @classmethod
    def read(cls, uc: Uc, addr: int):
        return cls.from_buffer_copy(uc.mem_read(addr, sizeof(cls)))


# ============================================================
# M128A
# ============================================================
class M128A(C.Structure):
    _fields_ = [
        ("Low",  C.c_uint64),   # 0x00
        ("High", C.c_int64),    # 0x08
    ]                           # 0x10 total

    def __int__(self):
        return int.from_bytes(bytes(self), 'little', signed=False)

    def to_x87_FPR(self):
        from unicorn.unicorn_py3.arch.intel import UcRegFPR
        value = int(self)
        mantissa = value & 0x7FFFFFFFFFFFFFFF
        exponent = (value >> 64) & 0x7FFF
        return UcRegFPR(exponent= exponent, mantissa=mantissa).value


# ============================================================
# NEON128
# ============================================================
class NEON128(C.Structure):
    _fields_ = [
        ("Low",  C.c_uint64),   # 0x00
        ("High", C.c_uint64),   # 0x08
    ]                           # 0x10 total

    def __int__(self):
        return int.from_bytes(bytes(self), 'little', signed=False)

# ============================================================
# X87_FLOATING_REGISTER # not a windows type but used by CPU
# ============================================================

class X87_FLOATING_REGISTER(C.Structure):
    _pack_ = 1
    _fields_ = [
        ("Data", C.c_ubyte * 10)
    ]

    def __int__(self):
        return int.from_bytes(bytes(self), 'little', signed=False)

    def register_type(self):
        from unicorn.unicorn_py3.arch.intel import UcRegFPR
        value = int(self)
        mantissa = value & 0x7FFFFFFFFFFFFFFF
        exponent = (value >> 64) & 0xFFFF
        return UcRegFPR(exponent= exponent, mantissa=mantissa).value

# ============================================================
# FLOATING_SAVE_AREA
# ============================================================
class FLOATING_SAVE_AREA(C.Structure):
    types = ['DWORD','DWORD','DWORD','DWORD','DWORD','DWORD','DWORD','BYTE[80]','DWORD']
    lookUps = {}
    _fields_ = [
        ("ControlWord",   C.c_uint32),      # 0x00
        ("StatusWord",    C.c_uint32),      # 0x04
        ("TagWord",       C.c_uint32),      # 0x08
        ("ErrorOffset",   C.c_uint32),      # 0x0C
        ("ErrorSelector", C.c_uint32),      # 0x10
        ("DataOffset",    C.c_uint32),      # 0x14
        ("DataSelector",  C.c_uint32),      # 0x18
        ("RegisterArea",  C.c_uint8 * 80),  # 0x1C
        ("Cr0NpxState",   C.c_uint32),      # 0x6C
    ]                                       # 0x70 total


# ============================================================
# XMM_SAVE_AREA32
# ============================================================
class XMM_SAVE_AREA32(C.Structure):
    types = ['WORD','WORD','BYTE','BYTE','WORD','DWORD','WORD','WORD','DWORD','WORD','WORD','DWORD','DWORD','M128A[8]','M128A[16]','BYTE[96]']
    lookUps = {}
    _fields_ = [
        ("ControlWord",    C.c_uint16),        # 0x00
        ("StatusWord",     C.c_uint16),        # 0x02
        ("TagWord",        C.c_uint8),         # 0x04
        ("Reserved1",      C.c_uint8),         # 0x05
        ("ErrorOpcode",    C.c_uint16),        # 0x06
        ("ErrorOffset",    C.c_uint32),        # 0x08
        ("ErrorSelector",  C.c_uint16),        # 0x0C
        ("Reserved2",      C.c_uint16),        # 0x0E
        ("DataOffset",     C.c_uint32),        # 0x10
        ("DataSelector",   C.c_uint16),        # 0x14
        ("Reserved3",      C.c_uint16),        # 0x16
        ("MxCsr",          C.c_uint32),        # 0x18
        ("MxCsr_Mask",     C.c_uint32),        # 0x1C
        ("FloatRegisters", M128A * 8),         # 0x20
        ("XmmRegisters",   M128A * 16),        # 0xA0
        ("Reserved4",      C.c_uint8 * 96),    # 0x1A0
    ]                                          # 0x200 total


# ============================================================
# CONTEXT64 float/vector union
# ============================================================
class CONTEXT64_FLT_UNION(C.Union):
    types  = ['XMM_SAVE_AREA32', 'NEON128[16]', 'DWORD64[32]', 'DWORD[128]']
    lookUps = {}
    _fields_ = [
        ("FltSave", XMM_SAVE_AREA32),
        ("Q",       NEON128 * 16),
        ("D",       C.c_uint64 * 32),
        ("S",       C.c_uint32 * 128),
    ]


# ============================================================
# EXCEPTION_RECORD
# ============================================================
class EXCEPTION_RECORD:
    class EXCEPTION_RECORD32(C.Structure):
        _fields_ = [
            ("ExceptionCode",        C.c_uint32),       # 0x00
            ("ExceptionFlags",       C.c_uint32),       # 0x04
            ("ExceptionRecord",      C.c_uint32),       # 0x08
            ("ExceptionAddress",     C.c_uint32),       # 0x0C
            ("NumberParameters",     C.c_uint32),       # 0x10
            ("ExceptionInformation", C.c_uint32 * 15),  # 0x14
        ]                                               # 0x50 total

    class EXCEPTION_RECORD64(C.Structure):
        _fields_ = [
            ("ExceptionCode",        C.c_uint32),       # 0x00
            ("ExceptionFlags",       C.c_uint32),       # 0x04
            ("ExceptionRecord",      C.c_uint64),       # 0x08
            ("ExceptionAddress",     C.c_uint64),       # 0x10
            ("NumberParameters",     C.c_uint32),       # 0x18
            ("unusedAlignment",      C.c_uint32),       # 0x1C
            ("ExceptionInformation", C.c_uint64 * 15),  # 0x20
        ]                                               # 0x98 total


# ============================================================
# EXCEPTION_REGISTRATION
# ============================================================
class EXCEPTION_REGISTRATION:
    class EXCEPTION_REGISTRATION32(C.Structure):
        types = ["PEXCEPTION_REGISTRATION", "PVOID"]
        lookUps = {}
        _fields_ = [
            ("Next",    C.c_uint32),    # 0x00
            ("Handler", C.c_uint32),    # 0x04
        ]                               # 0x08 total

    class EXCEPTION_REGISTRATION64(C.Structure):
        types = ["PEXCEPTION_REGISTRATION", "PVOID"]
        lookUps = {}
        _fields_ = [
            ("Next",    C.c_uint64),    # 0x00
            ("Handler", C.c_uint64),    # 0x08
        ]                               # 0x10 total


# ============================================================
# EXCEPTION_POINTERS
# ============================================================
class EXCEPTION_POINTERS:
    class EXCEPTION_POINTERS32(C.Structure):
        _fields_ = [
            ("ExceptionRecord", C.c_uint32),    # 0x00
            ("ContextRecord",   C.c_uint32),    # 0x04
        ]                                       # 0x08 total

    class EXCEPTION_POINTERS64(C.Structure):
        _fields_ = [
            ("ExceptionRecord", C.c_uint64),    # 0x00
            ("ContextRecord",   C.c_uint64),    # 0x08
        ]                                       # 0x10 total


# ============================================================
# CONTEXT
# ============================================================
class CONTEXT:
    class CONTEXT32(C.Structure):
        types = ['DWORD','DWORD','DWORD','DWORD','DWORD','DWORD','DWORD','FLOATING_SAVE_AREA','DWORD','DWORD','DWORD','DWORD','DWORD','DWORD','DWORD','DWORD','DWORD','DWORD','DWORD','DWORD','DWORD','DWORD','DWORD','DWORD','BYTE']
        lookUps = {0: ReverseLookUps.ThreadContextFlags}
        _fields_ = [
            ("ContextFlags",      C.c_uint32),          # 0x00
            ("Dr0",               C.c_uint32),          # 0x04
            ("Dr1",               C.c_uint32),          # 0x08
            ("Dr2",               C.c_uint32),          # 0x0C
            ("Dr3",               C.c_uint32),          # 0x10
            ("Dr6",               C.c_uint32),          # 0x14
            ("Dr7",               C.c_uint32),          # 0x18
            ("FloatSave",         FLOATING_SAVE_AREA),  # 0x1C
            ("SegGs",             C.c_uint32),          # 0x8C
            ("SegFs",             C.c_uint32),          # 0x90
            ("SegEs",             C.c_uint32),          # 0x94
            ("SegDs",             C.c_uint32),          # 0x98
            ("Edi",               C.c_uint32),          # 0x9C
            ("Esi",               C.c_uint32),          # 0xA0
            ("Ebx",               C.c_uint32),          # 0xA4
            ("Edx",               C.c_uint32),          # 0xA8
            ("Ecx",               C.c_uint32),          # 0xAC
            ("Eax",               C.c_uint32),          # 0xB0
            ("Ebp",               C.c_uint32),          # 0xB4
            ("Eip",               C.c_uint32),          # 0xB8
            ("SegCs",             C.c_uint32),          # 0xBC
            ("EFlags",            C.c_uint32),          # 0xC0
            ("Esp",               C.c_uint32),          # 0xC4
            ("SegSs",             C.c_uint32),          # 0xC8
            ("ExtendedRegisters", C.c_uint8 * 512),     # 0xCC
        ]                                               # 0x2CC total

    class CONTEXT64(C.Structure):
        types = ['DWORD64', 'DWORD64', 'DWORD64', 'DWORD64', 'DWORD64', 'DWORD64', 'DWORD', 'DWORD', 'WORD', 'WORD', 'WORD', 'WORD', 'WORD', 'WORD', 'DWORD', 'DWORD64', 'DWORD64', 'DWORD64', 'DWORD64', 'DWORD64', 'DWORD64', 'DWORD64', 'DWORD64', 'DWORD64', 'DWORD64', 'DWORD64', 'DWORD64', 'DWORD64', 'DWORD64', 'DWORD64', 'DWORD64', 'DWORD64', 'DWORD64', 'DWORD64', 'DWORD64', 'DWORD64', 'DWORD64', 'XMM_SAVE_AREA32', 'M128A[26]', 'DWORD64', 'DWORD64', 'DWORD64', 'DWORD64', 'DWORD64', 'DWORD64']
        lookUps = {6: ReverseLookUps.ThreadContextFlags}
        _fields_ = [
            ("P1Home",               C.c_uint64),           # 0x00
            ("P2Home",               C.c_uint64),           # 0x08
            ("P3Home",               C.c_uint64),           # 0x10
            ("P4Home",               C.c_uint64),           # 0x18
            ("P5Home",               C.c_uint64),           # 0x20
            ("P6Home",               C.c_uint64),           # 0x28
            ("ContextFlags",         C.c_uint32),           # 0x30
            ("MxCsr",                C.c_uint32),           # 0x34
            ("SegCs",                C.c_uint16),           # 0x38
            ("SegDs",                C.c_uint16),           # 0x3A
            ("SegEs",                C.c_uint16),           # 0x3C
            ("SegFs",                C.c_uint16),           # 0x3E
            ("SegGs",                C.c_uint16),           # 0x40
            ("SegSs",                C.c_uint16),           # 0x42
            ("EFlags",               C.c_uint32),           # 0x44
            ("Dr0",                  C.c_uint64),           # 0x48
            ("Dr1",                  C.c_uint64),           # 0x50
            ("Dr2",                  C.c_uint64),           # 0x58
            ("Dr3",                  C.c_uint64),           # 0x60
            ("Dr6",                  C.c_uint64),           # 0x68
            ("Dr7",                  C.c_uint64),           # 0x70
            ("Rax",                  C.c_uint64),           # 0x78
            ("Rcx",                  C.c_uint64),           # 0x80
            ("Rdx",                  C.c_uint64),           # 0x88
            ("Rbx",                  C.c_uint64),           # 0x90
            ("Rsp",                  C.c_uint64),           # 0x98
            ("Rbp",                  C.c_uint64),           # 0xA0
            ("Rsi",                  C.c_uint64),           # 0xA8
            ("Rdi",                  C.c_uint64),           # 0xB0
            ("R8",                   C.c_uint64),           # 0xB8
            ("R9",                   C.c_uint64),           # 0xC0
            ("R10",                  C.c_uint64),           # 0xC8
            ("R11",                  C.c_uint64),           # 0xD0
            ("R12",                  C.c_uint64),           # 0xD8
            ("R13",                  C.c_uint64),           # 0xE0
            ("R14",                  C.c_uint64),           # 0xE8
            ("R15",                  C.c_uint64),           # 0xF0
            ("Rip",                  C.c_uint64),           # 0xF8
            ("FltSave",              CONTEXT64_FLT_UNION),  # 0x100
            ("VectorRegister",       M128A * 26),           # 0x300
            ("VectorControl",        C.c_uint64),           # 0x4A0
            ("DebugControl",         C.c_uint64),           # 0x4A8
            ("LastBranchToRip",      C.c_uint64),           # 0x4B0
            ("LastBranchFromRip",    C.c_uint64),           # 0x4B8
            ("LastExceptionToRip",   C.c_uint64),           # 0x4C0
            ("LastExceptionFromRip", C.c_uint64),           # 0x4C8
        ]                                                    # 0x4D0 total


# ============================================================
# SCOPETABLE_ENTRY  (EH3 / EH4 scope table entry)
# ============================================================
class SCOPETABLE_ENTRY(C.Structure):
    _fields_ = [
        ("EnclosingLevel", C.c_int32),   # 0x00  signed; -1 = outermost
        ("FilterFunc",     C.c_uint32),  # 0x04  0 = __finally block
        ("HandlerFunc",    C.c_uint32),  # 0x08
    ]                                    # 0x0C total

# ============================================================
# CONTEXT helpers
# ============================================================

def snapshotContext(uc, arch: int):
    """Snapshot current Unicorn register state into a CONTEXT structure."""
    if arch == 32:
        ctx              = CONTEXT.CONTEXT32()
        ctx.ContextFlags = 0x10007      # CONTEXT_FULL
        ctx.Eax          = uc.reg_read(UC_X86_REG_EAX)
        ctx.Ebx          = uc.reg_read(UC_X86_REG_EBX)
        ctx.Ecx          = uc.reg_read(UC_X86_REG_ECX)
        ctx.Edx          = uc.reg_read(UC_X86_REG_EDX)
        ctx.Esi          = uc.reg_read(UC_X86_REG_ESI)
        ctx.Edi          = uc.reg_read(UC_X86_REG_EDI)
        ctx.Esp          = uc.reg_read(UC_X86_REG_ESP)
        ctx.Ebp          = uc.reg_read(UC_X86_REG_EBP)
        ctx.Eip          = uc.reg_read(UC_X86_REG_EIP)
        ctx.EFlags       = uc.reg_read(UC_X86_REG_EFLAGS)
        ctx.Dr0          = uc.reg_read(UC_X86_REG_DR0)
        ctx.Dr1          = uc.reg_read(UC_X86_REG_DR1)
        ctx.Dr2          = uc.reg_read(UC_X86_REG_DR2)
        ctx.Dr3          = uc.reg_read(UC_X86_REG_DR3)
        ctx.Dr6          = uc.reg_read(UC_X86_REG_DR6)
        ctx.Dr7          = uc.reg_read(UC_X86_REG_DR7)
        for name, register in (('SegCs', UC_X86_REG_CS), ('SegSs', UC_X86_REG_SS), ('SegDs', UC_X86_REG_DS), ('SegEs', UC_X86_REG_ES), ('SegFs', UC_X86_REG_FS), ('SegGs', UC_X86_REG_GS)):
            setattr(ctx, name, uc.reg_read(register))
        return ctx
    else:
        ctx              = CONTEXT.CONTEXT64()
        ctx.ContextFlags = 0x100007
        ctx.Rax          = uc.reg_read(UC_X86_REG_RAX)
        ctx.Rbx          = uc.reg_read(UC_X86_REG_RBX)
        ctx.Rcx          = uc.reg_read(UC_X86_REG_RCX)
        ctx.Rdx          = uc.reg_read(UC_X86_REG_RDX)
        ctx.Rsi          = uc.reg_read(UC_X86_REG_RSI)
        ctx.Rdi          = uc.reg_read(UC_X86_REG_RDI)
        ctx.Rsp          = uc.reg_read(UC_X86_REG_RSP)
        ctx.Rbp          = uc.reg_read(UC_X86_REG_RBP)
        ctx.R8           = uc.reg_read(UC_X86_REG_R8)
        ctx.R9           = uc.reg_read(UC_X86_REG_R9)
        ctx.R10          = uc.reg_read(UC_X86_REG_R10)
        ctx.R11          = uc.reg_read(UC_X86_REG_R11)
        ctx.R12          = uc.reg_read(UC_X86_REG_R12)
        ctx.R13          = uc.reg_read(UC_X86_REG_R13)
        ctx.R14          = uc.reg_read(UC_X86_REG_R14)
        ctx.R15          = uc.reg_read(UC_X86_REG_R15)
        ctx.Rip          = uc.reg_read(UC_X86_REG_RIP)
        ctx.EFlags       = uc.reg_read(UC_X86_REG_EFLAGS)
        ctx.Dr0          = uc.reg_read(UC_X86_REG_DR0)
        ctx.Dr1          = uc.reg_read(UC_X86_REG_DR1)
        ctx.Dr2          = uc.reg_read(UC_X86_REG_DR2)
        ctx.Dr3          = uc.reg_read(UC_X86_REG_DR3)
        ctx.Dr6          = uc.reg_read(UC_X86_REG_DR6)
        ctx.Dr7          = uc.reg_read(UC_X86_REG_DR7)
        ctx.MxCsr        = uc.reg_read(UC_X86_REG_MXCSR)
        for name, register in (('SegCs', UC_X86_REG_CS), ('SegSs', UC_X86_REG_SS), ('SegDs', UC_X86_REG_DS), ('SegEs', UC_X86_REG_ES), ('SegFs', UC_X86_REG_FS), ('SegGs', UC_X86_REG_GS)):
            setattr(ctx, name, uc.reg_read(register))
        return ctx


def restoreContext(uc, ctx, arch: int):
    """Restore Unicorn register state from a CONTEXT structure."""
    if arch == 32:
        uc.reg_write(UC_X86_REG_EAX,    ctx.Eax)
        uc.reg_write(UC_X86_REG_EBX,    ctx.Ebx)
        uc.reg_write(UC_X86_REG_ECX,    ctx.Ecx)
        uc.reg_write(UC_X86_REG_EDX,    ctx.Edx)
        uc.reg_write(UC_X86_REG_ESI,    ctx.Esi)
        uc.reg_write(UC_X86_REG_EDI,    ctx.Edi)
        uc.reg_write(UC_X86_REG_ESP,    ctx.Esp)
        uc.reg_write(UC_X86_REG_EBP,    ctx.Ebp)
        uc.reg_write(UC_X86_REG_EIP,    ctx.Eip)
        uc.reg_write(UC_X86_REG_EFLAGS, ctx.EFlags)
        print("restored eip: ctx.Eip")
    else:
        uc.reg_write(UC_X86_REG_RAX,    ctx.Rax)
        uc.reg_write(UC_X86_REG_RBX,    ctx.Rbx)
        uc.reg_write(UC_X86_REG_RCX,    ctx.Rcx)
        uc.reg_write(UC_X86_REG_RDX,    ctx.Rdx)
        uc.reg_write(UC_X86_REG_RSI,    ctx.Rsi)
        uc.reg_write(UC_X86_REG_RDI,    ctx.Rdi)
        uc.reg_write(UC_X86_REG_RSP,    ctx.Rsp)
        uc.reg_write(UC_X86_REG_RBP,    ctx.Rbp)
        uc.reg_write(UC_X86_REG_R8,     ctx.R8)
        uc.reg_write(UC_X86_REG_R9,     ctx.R9)
        uc.reg_write(UC_X86_REG_R10,    ctx.R10)
        uc.reg_write(UC_X86_REG_R11,    ctx.R11)
        uc.reg_write(UC_X86_REG_R12,    ctx.R12)
        uc.reg_write(UC_X86_REG_R13,    ctx.R13)
        uc.reg_write(UC_X86_REG_R14,    ctx.R14)
        uc.reg_write(UC_X86_REG_R15,    ctx.R15)
        uc.reg_write(UC_X86_REG_RIP,    ctx.Rip)
        uc.reg_write(UC_X86_REG_EFLAGS, ctx.EFlags)
        if ctx.ContextFlags & 8:
            from ...processThreadState import restoreFloatingContext
            restoreFloatingContext(uc, bytes(ctx.FltSave), 64)
            uc.reg_write(UC_X86_REG_MXCSR, ctx.MxCsr & 0xffff)


def writeContext(uc, address: int, arch: int, ctx=None) -> int:
    """
    Write a CONTEXT to emulated memory.
    If ctx is None, snapshots current Unicorn register state first.
    Returns the address written.
    """
    if ctx is None:
        ctx = snapshotContext(uc, arch)
    uc.mem_write(address, bytes(ctx))
    return address


def readContext(uc, address: int, arch: int):
    """Read CONTEXT from emulated memory."""
    if arch == 32:
        buf = bytes(uc.mem_read(address, C.sizeof(CONTEXT.CONTEXT32)))
        return CONTEXT.CONTEXT32.from_buffer_copy(buf)
    else:
        buf = bytes(uc.mem_read(address, C.sizeof(CONTEXT.CONTEXT64)))
        return CONTEXT.CONTEXT64.from_buffer_copy(buf)


def copyContext(src, arch: int):
    """
    Return a deep copy of a CONTEXT struct.
    Useful when you need to modify fields without mutating the original.
    """
    if arch == 32:
        return CONTEXT.CONTEXT32.from_buffer_copy(bytes(src))
    else:
        return CONTEXT.CONTEXT64.from_buffer_copy(bytes(src))


# ============================================================
# SEH chain helpers
# ============================================================

def getSEHChainHead(uc, arch: int) -> int:
    """Read fs:[0] to get the head of the SEH chain."""
    from beast.beast.modules import getTIBAddr
    tib      = getTIBAddr(arch)
    ptr_size = 4 if arch == 32 else 8
    raw      = bytes(uc.mem_read(tib, ptr_size))
    return int.from_bytes(raw, 'little')


def setSEHChainHead(uc, arch: int, address: int):
    """Write fs:[0] to update the head of the SEH chain."""
    from beast.beast.modules import getTIBAddr
    tib      = getTIBAddr(arch)
    ptr_size = 4 if arch == 32 else 8
    uc.mem_write(tib, address.to_bytes(ptr_size, 'little'))


def dumpSEHChain(uc, arch: int):
    """Walk and print the full SEH chain."""
    end_sentinel = 0xFFFFFFFF if arch == 32 else 0xFFFFFFFFFFFFFFFF
    head    = getSEHChainHead(uc, arch)
    current = head
    depth   = 0
    print(f"SEH Chain (fs:[0] = 0x{head:x}):")
    while current not in (end_sentinel, 0) and depth < 32:
        try:
            reg = readExceptionRegistration(uc, current, arch)
            print(f"  [{depth}] addr=0x{current:x}  handler=0x{reg.Handler:x}  next=0x{reg.Next:x}")
            current = reg.Next
            depth  += 1
        except Exception as e:
            print(f"  [{depth}] failed to read at 0x{current:x}: {e}")
            break
    if depth == 32:
        print("  [!] chain depth limit reached - possible corruption")


# ============================================================
# EXCEPTION_RECORD helpers
# ============================================================

def writeExceptionRecord(uc, address: int, arch: int,
                          exception_code: int,
                          exception_flags: int,
                          exception_address: int,
                          exception_record_ptr: int = 0,
                          number_parameters: int = 0,
                          exception_information: list = None) -> int:
    """Write EXCEPTION_RECORD to emulated memory. Returns bytes written."""
    if arch == 32:
        rec                      = EXCEPTION_RECORD.EXCEPTION_RECORD32()
        rec.ExceptionCode        = exception_code
        rec.ExceptionFlags       = exception_flags
        rec.ExceptionRecord      = exception_record_ptr
        rec.ExceptionAddress     = exception_address
        rec.NumberParameters     = number_parameters
        if exception_information:
            for i, val in enumerate(exception_information[:15]):
                rec.ExceptionInformation[i] = val
        uc.mem_write(address, bytes(rec))
        return C.sizeof(EXCEPTION_RECORD.EXCEPTION_RECORD32)
    else:
        rec                      = EXCEPTION_RECORD.EXCEPTION_RECORD64()
        rec.ExceptionCode        = exception_code
        rec.ExceptionFlags       = exception_flags
        rec.ExceptionRecord      = exception_record_ptr
        rec.ExceptionAddress     = exception_address
        rec.NumberParameters     = number_parameters
        if exception_information:
            for i, val in enumerate(exception_information[:15]):
                rec.ExceptionInformation[i] = val
        uc.mem_write(address, bytes(rec))
        return C.sizeof(EXCEPTION_RECORD.EXCEPTION_RECORD64)


def readExceptionRecord(uc, address: int, arch: int):
    """Read EXCEPTION_RECORD from emulated memory."""
    if arch == 32:
        buf = bytes(uc.mem_read(address, C.sizeof(EXCEPTION_RECORD.EXCEPTION_RECORD32)))
        return EXCEPTION_RECORD.EXCEPTION_RECORD32.from_buffer_copy(buf)
    else:
        buf = bytes(uc.mem_read(address, C.sizeof(EXCEPTION_RECORD.EXCEPTION_RECORD64)))
        return EXCEPTION_RECORD.EXCEPTION_RECORD64.from_buffer_copy(buf)


def updateExceptionRecord(uc, address: int, arch: int, **fields) -> None:
    """
    Read an EXCEPTION_RECORD from memory, update named fields, write it back.
    Example: updateExceptionRecord(uc, addr, 32, ExceptionFlags=1)
    """
    rec = readExceptionRecord(uc, address, arch)
    for name, val in fields.items():
        setattr(rec, name, val)
    uc.mem_write(address, bytes(rec))


# ============================================================
# EXCEPTION_REGISTRATION helpers
# ============================================================

def writeExceptionRegistration(uc, address: int, arch: int,
                                next_ptr: int,
                                handler_ptr: int) -> int:
    """
    Write EXCEPTION_REGISTRATION node to emulated memory.
    Returns bytes written.
    """
    if arch == 32:
        reg         = EXCEPTION_REGISTRATION.EXCEPTION_REGISTRATION32()
        reg.Next    = next_ptr
        reg.Handler = handler_ptr
        uc.mem_write(address, bytes(reg))
        return C.sizeof(EXCEPTION_REGISTRATION.EXCEPTION_REGISTRATION32)
    else:
        reg         = EXCEPTION_REGISTRATION.EXCEPTION_REGISTRATION64()
        reg.Next    = next_ptr
        reg.Handler = handler_ptr
        uc.mem_write(address, bytes(reg))
        return C.sizeof(EXCEPTION_REGISTRATION.EXCEPTION_REGISTRATION64)


def readExceptionRegistration(uc, address: int, arch: int):
    """Read EXCEPTION_REGISTRATION node from emulated memory."""
    if arch == 32:
        buf = bytes(uc.mem_read(address, C.sizeof(EXCEPTION_REGISTRATION.EXCEPTION_REGISTRATION32)))
        return EXCEPTION_REGISTRATION.EXCEPTION_REGISTRATION32.from_buffer_copy(buf)
    else:
        buf = bytes(uc.mem_read(address, C.sizeof(EXCEPTION_REGISTRATION.EXCEPTION_REGISTRATION64)))
        return EXCEPTION_REGISTRATION.EXCEPTION_REGISTRATION64.from_buffer_copy(buf)


def updateExceptionRegistration(uc, address: int, arch: int, **fields) -> None:
    """Read an EXCEPTION_REGISTRATION, update named fields, write it back."""
    reg = readExceptionRegistration(uc, address, arch)
    for name, val in fields.items():
        setattr(reg, name, val)
    uc.mem_write(address, bytes(reg))


# ============================================================
# EXCEPTION_POINTERS helpers
# ============================================================

def writeExceptionPointers(uc, address: int, arch: int,
                            exception_record_ptr: int,
                            context_ptr: int) -> int:
    """Write EXCEPTION_POINTERS to emulated memory. Returns bytes written."""
    if arch == 32:
        ptrs                 = EXCEPTION_POINTERS.EXCEPTION_POINTERS32()
        ptrs.ExceptionRecord = exception_record_ptr
        ptrs.ContextRecord   = context_ptr
        uc.mem_write(address, bytes(ptrs))
        return C.sizeof(EXCEPTION_POINTERS.EXCEPTION_POINTERS32)
    else:
        ptrs                 = EXCEPTION_POINTERS.EXCEPTION_POINTERS64()
        ptrs.ExceptionRecord = exception_record_ptr
        ptrs.ContextRecord   = context_ptr
        uc.mem_write(address, bytes(ptrs))
        return C.sizeof(EXCEPTION_POINTERS.EXCEPTION_POINTERS64)


def readExceptionPointers(uc, address: int, arch: int):
    """Read EXCEPTION_POINTERS from emulated memory."""
    if arch == 32:
        buf = bytes(uc.mem_read(address, C.sizeof(EXCEPTION_POINTERS.EXCEPTION_POINTERS32)))
        return EXCEPTION_POINTERS.EXCEPTION_POINTERS32.from_buffer_copy(buf)
    else:
        buf = bytes(uc.mem_read(address, C.sizeof(EXCEPTION_POINTERS.EXCEPTION_POINTERS64)))
        return EXCEPTION_POINTERS.EXCEPTION_POINTERS64.from_buffer_copy(buf)


def updateExceptionPointers(uc, address: int, arch: int, **fields) -> None:
    """Read EXCEPTION_POINTERS, update named fields, write it back."""
    ptrs = readExceptionPointers(uc, address, arch)
    for name, val in fields.items():
        setattr(ptrs, name, val)
    uc.mem_write(address, bytes(ptrs))


# ============================================================
# SCOPETABLE_ENTRY helpers
# ============================================================

def readScopeEntry(uc, scope_ptr: int, index: int) -> SCOPETABLE_ENTRY:
    """Read SCOPETABLE_ENTRY[index] from emulated memory."""
    entry_addr = scope_ptr + index * C.sizeof(SCOPETABLE_ENTRY)
    buf        = bytes(uc.mem_read(entry_addr, C.sizeof(SCOPETABLE_ENTRY)))
    return SCOPETABLE_ENTRY.from_buffer_copy(buf)


def writeScopeEntry(uc, scope_ptr: int, index: int,
                    enclosing_level: int,
                    filter_func: int,
                    handler_func: int) -> None:
    """Write a single SCOPETABLE_ENTRY[index] to emulated memory."""
    entry              = SCOPETABLE_ENTRY()
    entry.EnclosingLevel = enclosing_level
    entry.FilterFunc     = filter_func
    entry.HandlerFunc    = handler_func
    entry_addr = scope_ptr + index * C.sizeof(SCOPETABLE_ENTRY)
    uc.mem_write(entry_addr, bytes(entry))


def writeScopeTable(uc, scope_ptr: int,
                    entries: list) -> int:
    """
    Write a full scope table to emulated memory.
    entries is a list of (enclosing_level, filter_func, handler_func) tuples.
    Returns total bytes written.
    """
    total = 0
    for i, (enc, filt, hand) in enumerate(entries):
        writeScopeEntry(uc, scope_ptr, i, enc, filt, hand)
        total += C.sizeof(SCOPETABLE_ENTRY)
    return total


def readScopeTable(uc, scope_ptr: int, count: int) -> list:
    """
    Read `count` SCOPETABLE_ENTRYs from emulated memory.
    Returns list of SCOPETABLE_ENTRY objects.
    """
    return [readScopeEntry(uc, scope_ptr, i) for i in range(count)]

# ============================================================
# RUNTIME_FUNCTION (x64 .pdata entry)
# ============================================================
class RUNTIME_FUNCTION(C.Structure):
    _fields_ = [
        ("BeginAddress", C.c_uint32),   # 0x00
        ("EndAddress",   C.c_uint32),   # 0x04
        ("UnwindData",   C.c_uint32),   # 0x08
    ]                                   # 0x0C total

SIZEOF_RUNTIME_FUNCTION = C.sizeof(RUNTIME_FUNCTION)

# ============================================================
# RUNTIME_FUNCTION helpers
# ============================================================

def writeRuntimeFunction(uc, address: int, rf: RUNTIME_FUNCTION) -> int:
    uc.mem_write(address, bytes(rf))
    return address

def readRuntimeFunction(uc, address: int) -> RUNTIME_FUNCTION:
    buf = bytes(uc.mem_read(address, SIZEOF_RUNTIME_FUNCTION))
    return RUNTIME_FUNCTION.from_buffer_copy(buf)
# ============================================================
# DISPATCHER_CONTEXT (x64 only)
# ============================================================
class DISPATCHER_CONTEXT(C.Structure):
    _fields_ = [
        ("ControlPc",        C.c_uint64),   # 0x00
        ("ImageBase",        C.c_uint64),   # 0x08
        ("FunctionEntry",    C.c_uint64),   # 0x10  ptr to RUNTIME_FUNCTION in emulated mem
        ("EstablisherFrame", C.c_uint64),   # 0x18
        ("TargetIp",         C.c_uint64),   # 0x20
        ("ContextRecord",    C.c_uint64),   # 0x28  ptr to CONTEXT64 in emulated mem
        ("LanguageHandler",  C.c_uint64),   # 0x30
        ("HandlerData",      C.c_uint64),   # 0x38  ptr to language-specific data
        ("HistoryTable",     C.c_uint64),   # 0x40
        ("ScopeIndex",       C.c_uint32),   # 0x48
        ("Fill0",            C.c_uint32),   # 0x4C
    ]                                       # 0x50 total

SIZEOF_DISPATCHER_CONTEXT = C.sizeof(DISPATCHER_CONTEXT)


# ============================================================
# DISPATCHER_CONTEXT helpers
# ============================================================

def writeDispatcherContext(uc, address: int, dc: DISPATCHER_CONTEXT) -> int:
    uc.mem_write(address, bytes(dc))
    return address

def readDispatcherContext(uc, address: int) -> DISPATCHER_CONTEXT:
    buf = bytes(uc.mem_read(address, SIZEOF_DISPATCHER_CONTEXT))
    return DISPATCHER_CONTEXT.from_buffer_copy(buf)

# ============================================================
# UNWIND_HISTORY_TABLE_ENTRY
# ============================================================
class UNWIND_HISTORY_TABLE_ENTRY(C.Structure):
    _fields_ = [
        ("ImageBase",     C.c_uint64),   # 0x00
        ("FunctionEntry", C.c_uint64),   # 0x08
    ]                                    # 0x10 total

# ============================================================
# UNWIND_HISTORY_TABLE
# ============================================================
UNWIND_HISTORY_TABLE_SIZE = 12

class UNWIND_HISTORY_TABLE(C.Structure):
    _fields_ = [
        ("Count",       C.c_uint32),                                    # 0x00
        ("LocalHint",   C.c_uint8),                                     # 0x04
        ("GlobalHint",  C.c_uint8),                                     # 0x05
        ("Search",      C.c_uint8),                                     # 0x06
        ("Once",        C.c_uint8),                                     # 0x07
        ("LowAddress",  C.c_uint64),                                    # 0x08
        ("HighAddress", C.c_uint64),                                    # 0x10
        ("Entry",       UNWIND_HISTORY_TABLE_ENTRY * UNWIND_HISTORY_TABLE_SIZE),  # 0x18
    ]                                                                   # 0xF8 total

SIZEOF_UNWIND_HISTORY_TABLE = C.sizeof(UNWIND_HISTORY_TABLE)




class UnwindCode:
    __slots__ = ("CodeOffset", "UnwindOp", "OpInfo")
    def __init__(self, byte0, byte1):
        self.CodeOffset = byte0
        self.UnwindOp   = byte1 & 0xF
        self.OpInfo     = (byte1 >> 4) & 0xF

class UnwindInfo:
    __slots__ = ("Version", "Flags", "SizeOfProlog", "CountOfCodes",
                 "FrameRegister", "FrameOffset", "UnwindCode")
    def __init__(self, version, flags, size_of_prolog, count_of_codes,
                 frame_register, frame_offset, codes):
        self.Version       = version
        self.Flags         = flags
        self.SizeOfProlog  = size_of_prolog
        self.CountOfCodes  = count_of_codes
        self.FrameRegister = frame_register
        self.FrameOffset   = frame_offset
        self.UnwindCode    = codes
# ============================================================
# Struct size constants (convenience)
# ============================================================

SIZEOF_EXCEPTION_RECORD32      = C.sizeof(EXCEPTION_RECORD.EXCEPTION_RECORD32)
SIZEOF_EXCEPTION_RECORD64      = C.sizeof(EXCEPTION_RECORD.EXCEPTION_RECORD64)
SIZEOF_EXCEPTION_REGISTRATION32 = C.sizeof(EXCEPTION_REGISTRATION.EXCEPTION_REGISTRATION32)
SIZEOF_EXCEPTION_REGISTRATION64 = C.sizeof(EXCEPTION_REGISTRATION.EXCEPTION_REGISTRATION64)
SIZEOF_EXCEPTION_POINTERS32    = C.sizeof(EXCEPTION_POINTERS.EXCEPTION_POINTERS32)
SIZEOF_EXCEPTION_POINTERS64    = C.sizeof(EXCEPTION_POINTERS.EXCEPTION_POINTERS64)
SIZEOF_CONTEXT32               = C.sizeof(CONTEXT.CONTEXT32)
SIZEOF_CONTEXT64               = C.sizeof(CONTEXT.CONTEXT64)
SIZEOF_SCOPETABLE_ENTRY        = C.sizeof(SCOPETABLE_ENTRY)


###########################################################################################

class DLGTEMPLATE(C.Structure):
    types = ['DWORD', 'DWORD', 'WORD', 'short', 'short', 'short', 'short']
    lookUps = {}
    _fields_ = [
        ("style",           C.c_uint32),
        ("dwExtendedStyle", C.c_uint32),
        ("cdit",            C.c_uint16),
        ("x",               C.c_int16),
        ("y",               C.c_int16),
        ("cx",              C.c_int16),
        ("cy",              C.c_int16),
    ] 


def readDlgTemplate(uc, address):
    """
    Reads a classic DLGTEMPLATE at `address`, including its variable-length
    menu/class/title tail. Returns None if this is actually a DLGTEMPLATEEX
    (detected via the signature WORD at offset 2 == 0xFFFF — the standard
    documented way to distinguish the two, since they're incompatible
    layouts) or if the read/parse fails outright.
    """
    try:
        sig = int.from_bytes(uc.mem_read(address + 2, 2), 'little')
        if sig == 0xFFFF:
            return None  # DLGTEMPLATEEX — different layout, not handled here

        buf = bytes(uc.mem_read(address, C.sizeof(DLGTEMPLATE)))
        tmpl = DLGTEMPLATE.from_buffer_copy(buf)
        offset = address + C.sizeof(DLGTEMPLATE)

        def read_sz_or_ord(off):
            first = int.from_bytes(uc.mem_read(off, 2), 'little')
            if first == 0x0000:
                return None, off + 2
            if first == 0xFFFF:
                ordinal = int.from_bytes(uc.mem_read(off + 2, 2), 'little')
                return f"#{ordinal}", off + 4
            chars, p = [], off
            while True:
                ch = int.from_bytes(uc.mem_read(p, 2), 'little')
                p += 2
                if ch == 0:
                    break
                chars.append(chr(ch))
            return ''.join(chars), p

        tmpl.menu,  offset = read_sz_or_ord(offset)
        tmpl.cls,   offset = read_sz_or_ord(offset)
        tmpl.title, offset = read_sz_or_ord(offset)
        return tmpl
    except Exception:
        return None

class SCROLLINFO(C.Structure):
    types = ['UINT', 'UINT', 'int', 'int', 'UINT', 'int', 'int']
    lookUps = {}
    _fields_ = [
        ("cbSize",    C.c_uint32),
        ("fMask",     C.c_uint32),
        ("nMin",      C.c_int32),
        ("nMax",      C.c_int32),
        ("nPage",     C.c_uint32),
        ("nPos",      C.c_int32),
        ("nTrackPos", C.c_int32),
    ]

def get_SCROLLINFO(uc, address, em):
    return SCROLLINFO.from_buffer_copy(uc.mem_read(address, C.sizeof(SCROLLINFO)))


class OBJECT_ATTRIBUTES(C.Structure):
    types = ['ULONG', 'HANDLE', 'PUNICODE_STRING', 'ULONG', 'PVOID', 'PVOID']
    lookUps = {}
    _fields_ = [
        ("Length",                   C.c_uint32),
        ("RootDirectory",            POINTER_64BIT),
        ("ObjectName",               POINTER_64BIT),
        ("Attributes",               C.c_uint32),
        ("SecurityDescriptor",       POINTER_64BIT),
        ("SecurityQualityOfService", POINTER_64BIT),
    ]

def get_OBJECT_ATTRIBUTES(uc, address, em):
    return OBJECT_ATTRIBUTES.from_buffer_copy(uc.mem_read(address, C.sizeof(OBJECT_ATTRIBUTES)))












#############################TIME STRUCTURES################################################

class SYSTEMTIME(C.Structure):
    _fields_ = [
        ("wYear",         C.c_uint16),  # 0x00
        ("wMonth",        C.c_uint16),  # 0x02  1=January, 12=December
        ("wDayOfWeek",    C.c_uint16),  # 0x04  0=Sunday, 6=Saturday
        ("wDay",          C.c_uint16),  # 0x06
        ("wHour",         C.c_uint16),  # 0x08
        ("wMinute",       C.c_uint16),  # 0x0A
        ("wSecond",       C.c_uint16),  # 0x0C
        ("wMilliseconds", C.c_uint16),  # 0x0E
    ]                                   # 0x10 total
    types = ["WORD"] * 8
    lookUps = {}

def systemTimeFromNs(timeNs: int) -> SYSTEMTIME:
    """
    Convert a nanosecond timestamp (Windows epoch, Jan 1 1601)
    to a SYSTEMTIME structure.
    Uses em.currentDateTime() convention of subtracting WINDOWS_EPOCH_OFFSET_NS
    to get a Unix timestamp for localtime conversion.
    """
    import time as _time

    unix_ns  = timeNs - WINDOWS_EPOCH_OFFSET_NS
    unix_sec = unix_ns / 1_000_000_000
    ms       = (unix_ns % 1_000_000_000) // 1_000_000

    t = _time.localtime(unix_sec)

    st = SYSTEMTIME()
    st.wYear         = t.tm_year
    st.wMonth        = t.tm_mon
    st.wDayOfWeek    = (t.tm_wday + 1) % 7  # Python: 0=Mon, Windows: 0=Sun
    st.wDay          = t.tm_mday
    st.wHour         = t.tm_hour
    st.wMinute       = t.tm_min
    st.wSecond       = t.tm_sec
    st.wMilliseconds = ms

    return st


def writeSystemTime(uc: Uc, buffer: int, timeNs: int):
    """
    Write a SYSTEMTIME structure into emulated memory.
    timeNs is nanoseconds since Windows epoch (Jan 1 1601).
    """
    from ctypes import sizeof

    st = systemTimeFromNs(timeNs)
    uc.mem_write(buffer, bytes(st))

    print(f"DEBUG: writeSystemTime at 0x{buffer:x}: "
          f"{st.wYear}-{st.wMonth:02d}-{st.wDay:02d} "
          f"{st.wHour:02d}:{st.wMinute:02d}:{st.wSecond:02d}.{st.wMilliseconds:03d} "
          f"DoW={st.wDayOfWeek}")

    return sizeof(SYSTEMTIME)


############################################################################################




############## START NTQueryObject Structures ########################
class UNICODE_STRING32(C.Structure):
    _fields_ = [
        ("Length", C.c_uint16),
        ("MaximumLength", C.c_uint16),
        ("Buffer", C.c_uint32),  # Pointer to wide string
    ]

class UNICODE_STRING64(C.Structure):
    _fields_ = [
        ("Length", C.c_uint16),
        ("MaximumLength", C.c_uint16),
        ("Padding", C.c_uint32),
        ("Buffer", C.c_uint64),  # Pointer to wide string
    ]

class GENERIC_MAPPING(C.Structure):
    _fields_ = [
        ("GenericRead", C.c_uint32),
        ("GenericWrite", C.c_uint32),
        ("GenericExecute", C.c_uint32),
        ("GenericAll", C.c_uint32),
    ]

class OBJECT_TYPE_INFORMATION32(C.Structure):
    _fields_ = [
        ("TypeName", UNICODE_STRING32),           # 0x00
        ("TotalNumberOfObjects", C.c_uint32),     # 0x08
        ("TotalNumberOfHandles", C.c_uint32),     # 0x0C
        ("TotalNumberOfPages", C.c_uint32),       # 0x10
        ("TotalNumberOfBytes", C.c_uint32),       # 0x14
        ("HighWaterNumberOfObjects", C.c_uint32), # 0x18
        ("HighWaterNumberOfHandles", C.c_uint32), # 0x1C
        ("HighWaterNumberOfPages", C.c_uint32),   # 0x20
        ("HighWaterNumberOfBytes", C.c_uint32),   # 0x24
        ("InvalidAttributes", C.c_uint32),        # 0x28
        ("GenericMapping", GENERIC_MAPPING),      # 0x2C
        ("ValidAccessMask", C.c_uint32),          # 0x3C
        ("SecurityRequired", C.c_uint8),          # 0x40
        ("MaintainHandleCount", C.c_uint8),       # 0x41
        ("TypeIndex", C.c_uint8),                 # 0x42
        ("ReservedByte", C.c_uint8),              # 0x43
        ("PoolType", C.c_uint32),                 # 0x44
        ("DefaultPagedPoolCharge", C.c_uint32),   # 0x48
        ("DefaultNonPagedPoolCharge", C.c_uint32),# 0x4C
    ]

class OBJECT_TYPE_INFORMATION64(C.Structure):
    _fields_ = [
        ("TypeName", UNICODE_STRING64),           # 0x00
        ("TotalNumberOfObjects", C.c_uint32),     # 0x10
        ("TotalNumberOfHandles", C.c_uint32),     # 0x14
        ("TotalNumberOfPages", C.c_uint32),       # 0x18
        ("TotalNumberOfBytes", C.c_uint32),       # 0x1C
        ("HighWaterNumberOfObjects", C.c_uint32), # 0x20
        ("HighWaterNumberOfHandles", C.c_uint32), # 0x24
        ("HighWaterNumberOfPages", C.c_uint32),   # 0x28
        ("HighWaterNumberOfBytes", C.c_uint32),   # 0x2C
        ("InvalidAttributes", C.c_uint32),        # 0x30
        ("GenericMapping", GENERIC_MAPPING),      # 0x34
        ("ValidAccessMask", C.c_uint32),          # 0x44
        ("SecurityRequired", C.c_uint8),          # 0x48
        ("MaintainHandleCount", C.c_uint8),       # 0x49
        ("TypeIndex", C.c_uint8),                 # 0x4A
        ("ReservedByte", C.c_uint8),              # 0x4B
        ("PoolType", C.c_uint32),                 # 0x4C
        ("DefaultPagedPoolCharge", C.c_uint32),   # 0x50
        ("DefaultNonPagedPoolCharge", C.c_uint32),# 0x54
    ]

class OBJECT_TYPES_INFORMATION(C.Structure):
    _fields_ = [
        ("NumberOfTypes", C.c_uint32),
        # Followed by array of OBJECT_TYPE_INFORMATION
    ]

# Helper functions
def makeObjectTypeInformation(typeName: str, totalObjects: int, arch: int):
    """Create an OBJECT_TYPE_INFORMATION structure"""
    if arch == 64:
        typeInfo = OBJECT_TYPE_INFORMATION64()
    else:
        typeInfo = OBJECT_TYPE_INFORMATION32()

    # Set counts
    typeInfo.TotalNumberOfObjects = totalObjects
    typeInfo.TotalNumberOfHandles = 0
    typeInfo.TotalNumberOfPages = 0
    typeInfo.TotalNumberOfBytes = 0
    typeInfo.HighWaterNumberOfObjects = totalObjects
    typeInfo.HighWaterNumberOfHandles = 0
    typeInfo.HighWaterNumberOfPages = 0
    typeInfo.HighWaterNumberOfBytes = 0
    typeInfo.InvalidAttributes = 0
    typeInfo.ValidAccessMask = 0x1F0FFF  # STANDARD_RIGHTS_ALL
    typeInfo.SecurityRequired = 0
    typeInfo.MaintainHandleCount = 0
    typeInfo.TypeIndex = 0
    typeInfo.ReservedByte = 0
    typeInfo.PoolType = 0  # NonPagedPool
    typeInfo.DefaultPagedPoolCharge = 0
    typeInfo.DefaultNonPagedPoolCharge = 0

    # TypeName will be filled in separately when writing to memory
    return typeInfo

def writeObjectTypesInformation(uc: Uc, buffer: int, debugged: bool, arch: int):
    """
    Write OBJECT_TYPES_INFORMATION structure with multiple object types.
    The strings are placed within the same buffer so pointers are valid.
    Returns the total size written.
    """
    from ctypes import sizeof

    is64 = (arch == 64)

    # Define the types we'll create
    typeInfos = [
        ("File", 100),
        ("Process", 50),
        ("DebugObject", 1 if debugged else 0),
    ]

    # Write header: NumberOfTypes
    numTypes = len(typeInfos)
    uc.mem_write(buffer, numTypes.to_bytes(4, 'little'))
    uc.mem_write(buffer + 4, (0).to_bytes(4, 'little'))  # Reserved[1]
    uc.mem_write(buffer + 8, (0).to_bytes(4, 'little')) #Reserved[2]

    print(f"DEBUG: Writing {numTypes} object types at 0x{buffer:x}")

    # Calculate layout
    header_size = 12
    if is64:
        type_struct_size = sizeof(OBJECT_TYPE_INFORMATION64)
    else:
        type_struct_size = sizeof(OBJECT_TYPE_INFORMATION32)

    # Structures start immediately after header
    structs_start = buffer + header_size
    structs_size = type_struct_size * numTypes

    # Strings start after all structures, aligned
    strings_start = structs_start + structs_size
    strings_start = (strings_start + 15) & ~15  # Align to 16 bytes

    print(f"DEBUG: Structs at 0x{structs_start:x}, Strings at 0x{strings_start:x}")

    current_struct_offset = structs_start
    current_string_offset = strings_start

    for idx, (typeName, totalObjects) in enumerate(typeInfos):
        print(f"DEBUG: Type #{idx}: '{typeName}' with {totalObjects} objects")

        # Create the structure
        typeInfo = makeObjectTypeInformation(typeName, totalObjects, arch)

        # Write the string to the buffer FIRST
        nameBytes = typeName.encode('utf-16le') + b'\x00\x00'
        uc.mem_write(current_string_offset, nameBytes)
        print(f"DEBUG:   String at 0x{current_string_offset:x} (within buffer)")

        # Set up UNICODE_STRING to point to the string IN THE BUFFER
        typeInfo.TypeName.Length = len(nameBytes) - 2
        typeInfo.TypeName.MaximumLength = len(nameBytes)
        typeInfo.TypeName.Buffer = current_string_offset  # Pointer is within buffer!

        # Write the structure
        uc.mem_write(current_struct_offset, bytes(typeInfo))
        print(f"DEBUG:   Struct at 0x{current_struct_offset:x}, points to string at 0x{current_string_offset:x}")

        # Move to next positions
        current_struct_offset += type_struct_size
        current_string_offset += len(nameBytes)
        current_string_offset = (current_string_offset + 7) & ~7  # Align strings to 8 bytes

    total_size = current_string_offset - buffer
    print(f"DEBUG: Total size: {total_size} bytes")
    return total_size
############# END NTQueryObject Structures ####################




############ HEAP Structs ######################
class HEAP_ENTRY32(C.Structure):
    _fields_ = [
        ("Size",              C.c_uint16),
        ("Flags",             C.c_uint8),
        ("SmallTagIndex",     C.c_uint8),
        ("PreviousSize",      C.c_uint16),
        ("SegmentOffset",     C.c_uint8),
        ("UnusedBytes",       C.c_uint8),
    ]

class HEAP_ENTRY64(C.Structure):
    _fields_ = [
        ("Size",              C.c_uint64),
        ("Flags",             C.c_uint8),
        ("SmallTagIndex",     C.c_uint8),
        ("PreviousSize",      C.c_uint16),
        ("SegmentOffset",     C.c_uint8),
        ("UnusedBytes",       C.c_uint8),
        ("LFHFlags",          C.c_uint8),
        ("Padding",           C.c_uint8),
    ]

class LIST_ENTRY32(C.Structure):
    _fields_ = [
        ("Flink",    C.c_uint32),
        ("Blink",    C.c_uint32),
    ]

class LIST_ENTRY64(C.Structure):
    _fields_ = [
        ("Flink",    C.c_uint64),
        ("Blink",    C.c_uint64),
    ]

class RTLP_HEAP_COMMIT_LIMIT_DATA32(C.Structure):
    _fields_ = [
        ("CommitLimitBytes",       SIZE_T_32BIT),
        ("CommitLimitFailureCode", SIZE_T_32BIT),
    ]

class RTLP_HEAP_COMMIT_LIMIT_DATA64(C.Structure):
    _fields_ = [
        ("CommitLimitBytes",       SIZE_T_64BIT),
        ("CommitLimitFailureCode", SIZE_T_64BIT),
    ]


# ============================================================
# DYNAMIC_FUNCTION_TABLE
# ============================================================
class LARGE_INTEGER(C.Union):
    class _S(C.Structure):
        _fields_ = [("LowPart", C.c_uint32), ("HighPart", C.c_int32)]
    _fields_ = [("u", _S), ("QuadPart", C.c_int64)]

class DYNAMIC_FUNCTION_TABLE(C.Structure):
    types = ['LIST_ENTRY', 'PRUNTIME_FUNCTION', 'LARGE_INTEGER', 'ULONG64', 'ULONG64', 'ULONG64', 'PGET_RUNTIME_FUNCTION_CALLBACK',
    'PVOID', 'PWCHAR', 'FUNCTION_TABLE_TYPE', 'ULONG']
    class FUNCTION_TABLE_TYPE(ReverseLookUpEnum):
        RF_SORTED = 0
        RF_UNSORTED = 1
        RF_CALLBACK = 2
        RF_KERNEL_DYNAMIC = 3
    lookUps = {9: FUNCTION_TABLE_TYPE} 
    _fields_ = [
        ("ListEntry", LIST_ENTRY64),
        ("FunctionTable", POINTER_64BIT),
        ("TimeStamp", LARGE_INTEGER),
        ("MinimumAddress", ULONG64),
        ("MaximumAddress", ULONG64),
        ("BaseAddress", ULONG64),
        ("Callback", POINTER_64BIT),
        ("Context", POINTER_64BIT),
        ("OutOfProcessCallbackDll", POINTER_64BIT),
        ("Type", DWORD),
        ("EntryCount", ULONG)
        #TreeNode, TreeNodeMin, and TreeNodeMax might need to be included for Windows 10 
    ]

def writeDynamicTable(uc, em, address, function_table_field, entry_count,
                       base_addr, min_addr, max_addr, callback, context,
                       oopc_dll, table_type):
    try:
        table = DYNAMIC_FUNCTION_TABLE()
        listentry = LIST_ENTRY64()
        table.ListEntry = insertDynamicTable(uc, em, table, address)
        table.FunctionTable = function_table_field
        table.EntryCount    = entry_count
        table.BaseAddress   = base_addr
        table.Callback      = callback
        table.Context       = context
        table.Type          = table_type
        table.MinimumAddress = min_addr
        table.MaximumAddress = max_addr
        table.OutOfProcessCallbackDll = oopc_dll
        uc.mem_write(address, bytes(table))
        return True
    except Exception as e:
        print(e, traceback.format_exc())
        return False
    
def insertDynamicTable(uc, em, table, address):
    listentry = LIST_ENTRY64()
    if len(em.dynamicTableAddresses) != 0:
        prev_addr = em.dynamicTableAddresses[-1]
        previousTable = readDynamicTable(uc, prev_addr)
        listentry.Blink = prev_addr
        listentry.Flink = 0   

        previousTable.ListEntry.Flink = address
        uc.mem_write(prev_addr, bytes(previousTable))   
    else:
        listentry.Blink = em.functionTableListTail
        listentry.Flink = 0
    return listentry


def readDynamicTable(uc, address):
    try:
        buf = bytes(uc.mem_read(address, C.sizeof(DYNAMIC_FUNCTION_TABLE)))
        return DYNAMIC_FUNCTION_TABLE.from_buffer_copy(buf)
    except Exception as e:
        print(e, traceback.format_exc()) 

# class MEMORYSTATUSEX(C.Structure):
#     types = ['DWORD', 'DWORD', 'DWORDLONG', 'DWORDLONG', 'DWORDLONG', 'DWORDLONG', 'DWORDLONG', 'DWORDLONG', 'DWORDLONG']
#     lookUps = {}
#     _fields_ = [
#         ("dwLength",                C.c_int32), # DWORD
#         ("dwMemoryLoad",            C.c_int32), # DWORD
#         ("ullTotalPhys",            C.c_int64), # DWORDLONG
#         ("ullAvailPhys",            C.c_int64), # DWORDLONG
#         ("ullTotalPageFile",        C.c_int64), # DWORDLONG
#         ("ullAvailPageFile",        C.c_int64), # DWORDLONG
#         ("ullTotalVirtual",         C.c_int64), # DWORDLONG
#         ("ullAvailVirtual",         C.c_int64), # DWORDLONG
#         ("ullAvailExtendedVirtual", C.c_int64)  # DWORDLONG
#     ]

class HEAP32(C.Structure):
    _fields_ = [
        ("Entry",                          HEAP_ENTRY32),                  # 0x000
        ("SegmentSignature",               C.c_uint32),                    # 0x008
        ("SegmentFlags",                   C.c_uint32),                    # 0x00c
        ("SegmentListEntry",               LIST_ENTRY32),                  # 0x010
        ("Heap",                           C.c_uint32),                    # 0x018
        ("BaseAddress",                    C.c_uint32),                    # 0x01c
        ("NumberOfPages",                  C.c_uint32),                    # 0x020
        ("FirstEntry",                     C.c_uint32),                    # 0x024
        ("LastValidEntry",                 C.c_uint32),                    # 0x028
        ("NumberOfUnCommittedPages",       C.c_uint32),                    # 0x02c
        ("NumberOfUnCommittedRanges",      C.c_uint32),                    # 0x030
        ("SegmentAllocatorBackTraceIndex", C.c_uint16),                    # 0x034
        ("Reserved",                       C.c_uint16),                    # 0x036
        ("UCRSegmentList",                 LIST_ENTRY32),                  # 0x038
        ("Flags",                          C.c_uint32),                    # 0x040
        ("ForceFlags",                     C.c_uint32),                    # 0x044
        ("CompatibilityFlags",             C.c_uint32),                    # 0x048
        ("EncodeFlagMask",                 C.c_uint32),                    # 0x04c
        ("Encoding",                       HEAP_ENTRY32),                  # 0x050
        ("Interceptor",                    C.c_uint32),                    # 0x058
        ("VirtualMemoryThreshold",         C.c_uint32),                    # 0x05c
        ("Signature",                      C.c_uint32),                    # 0x060
        ("SegmentReserve",                 C.c_uint32),                    # 0x064
        ("SegmentCommit",                  C.c_uint32),                    # 0x068
        ("DeCommitFreeBlockThreshold",     C.c_uint32),                    # 0x06c
        ("DeCommitTotalFreeThreshold",     C.c_uint32),                    # 0x070
        ("TotalFreeSize",                  C.c_uint32),                    # 0x074
        ("MaximumAllocationSize",          C.c_uint32),                    # 0x078
        ("ProcessHeapsListIndex",          C.c_uint16),                    # 0x07c
        ("HeaderValidateLength",           C.c_uint16),                    # 0x07e
        ("HeaderValidateCopy",             C.c_uint32),                    # 0x080
        ("NextAvailableTagIndex",          C.c_uint16),                    # 0x084
        ("MaximumTagIndex",                C.c_uint16),                    # 0x086
        ("TagEntries",                     C.c_uint32),                    # 0x088
        ("UCRList",                        LIST_ENTRY32),                  # 0x08c
        ("AlignRound",                     C.c_uint32),                    # 0x094
        ("AlignMask",                      C.c_uint32),                    # 0x098
        ("VirtualAllocdBlocks",            LIST_ENTRY32),                  # 0x09c
        ("SegmentList",                    LIST_ENTRY32),                  # 0x0a4
        ("AllocatorBackTraceIndex",        USHORT),                        # 0x0ac
        ("NonDedicatedListLength",         ULONG),                         # 0x0b0
        ("BlocksIndex",                    PVOID_32BIT),                   # 0x0b4
        ("UCRIndex",                       PVOID_32BIT),                   # 0x0b8
        ("PseudoTagEntries",               POINTER_32BIT),                 # 0x0bc
        ("FreeLists",                      LIST_ENTRY32),                  # 0x0c0
        ("LockVariable",                   POINTER_32BIT),                 # 0x0c8
        ("CommitRoutine",                  POINTER_32BIT),                 # 0x0cc
        ("StackTraceInitVar",              POINTER_32BIT),                 # 0x0d0
        ("CommitLimitData",                RTLP_HEAP_COMMIT_LIMIT_DATA32), # 0x0d4
        ("UserContext",                    PVOID_32BIT),                   # 0x0dc
        ("Spare",                          ULONG_PTR_32BIT),               # 0x0e0
        ("FrontEndHeap",                   PVOID_32BIT),                   # 0x0e4
        ("FrontHeapLockCount",             USHORT),                        # 0x0e8
        ("FrontEndHeapType",               UCHAR),                         # 0x0ea
        ("RequestedFrontEndHeapType",      UCHAR),                         # 0x0eb
        ("FrontEndHeapUsageData",          POINTER_32BIT),                 # 0x0ec
        ("FrontEndHeapMaximumIndex",       USHORT),                        # 0x0f0
        ("FrontEndHeapStatusBitmap",       UCHAR * 129),                   # 0x0f2
        ("InternalFlags",                  UCHAR),                         # 0x1f3
    ]

class HEAP64(C.Structure):
    _fields_ = [
        ("Entry",                           HEAP_ENTRY64),           # 0x00
        ("SegmentSignature",                C.c_uint32),             # 0x10
        ("SegmentFlags",                    C.c_uint32),             # 0x14
        ("SegmentListEntry",                LIST_ENTRY64),           # 0x18
        ("Heap",                            C.c_uint64),             # 0x28
        ("BaseAddress",                     C.c_uint64),             # 0x30
        ("NumberOfPages",                   C.c_uint32),             # 0x38
        ("Padding1",                        C.c_uint32),             # 0x3C
        ("FirstEntry",                      C.c_uint64),             # 0x40
        ("LastValidEntry",                  C.c_uint64),             # 0x48
        ("NumberOfUnCommittedPages",        C.c_uint32),             # 0x50
        ("NumberOfUnCommittedRanges",       C.c_uint32),             # 0x54
        ("SegmentAllocatorBackTraceIndex",  C.c_uint16),             # 0x58
        ("Reserved",                        C.c_uint16),             # 0x5A
        ("Padding2",                        C.c_uint32),             # 0x5C
        ("UCRSegmentList",                  LIST_ENTRY64),           # 0x60
        ("Flags",                           C.c_uint32),             # 0x70 *** HERE ***
        ("ForceFlags",                      C.c_uint32),             # 0x74 *** HERE ***
        ("CompatibilityFlags",              C.c_uint32),             # 0x78
        ("EncodeFlagMask",                  C.c_uint32),             # 0x7C
        ("Encoding",                        HEAP_ENTRY64),           # 0x80
        ("PointerKey",                      C.c_uint32),             # 0x90
        ("Interceptor",                     C.c_uint32),             # 0x94
        ("VirtualMemoryThreshold",          C.c_uint32),             # 0x98
        ("Signature",                       C.c_uint32),             # 0x9C
        ("SegmentReserve",                  C.c_uint64),             # 0xA0
        ("SegmentCommit",                   C.c_uint64),             # 0xA8
        ("DeCommitFreeBlockThreshold",      C.c_uint64),             # 0xB0
        ("DeCommitTotalFreeThreshold",      C.c_uint64),             # 0xB8
        ("TotalFreeSize",                   C.c_uint64),             # 0xC0
        ("MaximumAllocationSize",           C.c_uint64),             # 0xC8
        ("ProcessHeapsListIndex",           C.c_uint16),             # 0xD0
        ("HeaderValidateLength",            C.c_uint16),             # 0xD2
        ("Padding3",                        C.c_uint32),             # 0xD4
        ("HeaderValidateCopy",              C.c_uint64),             # 0xD8
        ("NextAvailableTagIndex",           C.c_uint16),             # 0xE0
        ("MaximumTagIndex",                 C.c_uint16),             # 0xE2
        ("Padding4",                        C.c_uint32),             # 0xE4
        ("TagEntries",                      C.c_uint64),             # 0xE8
        ("UCRList",                         LIST_ENTRY64),           # 0xF0
        ("AlignRound",                      C.c_uint64),             # 0x100
        ("AlignMask",                       C.c_uint64),             # 0x108
        ("VirtualAllocdBlocks",             LIST_ENTRY64),           # 0x110
        ("SegmentList",                     LIST_ENTRY64),           # 0x120
        ("AllocatorBackTraceIndex",         USHORT),                 # 0x130
        ("NonDedicatedListLength",          ULONG),
        ("BlocksIndex",                     PVOID_64BIT),
        ("UCRIndex",                        PVOID_64BIT),
        ("PseudoTagEntries",                POINTER_64BIT),
        ("FreeLists",                       LIST_ENTRY64),
        ("LockVariable",                    POINTER_64BIT),
        ("CommitRoutine",                   POINTER_64BIT),
        ("StackTraceInitVar",               POINTER_64BIT),
        ("CommitLimitData",                 RTLP_HEAP_COMMIT_LIMIT_DATA64),
        ("UserContext",                     PVOID_64BIT),
        ("Spare",                           ULONG_PTR_64BIT),
        ("FrontEndHeap",                    PVOID_64BIT),
        ("FrontHeapLockCount",              USHORT),
        ("FrontEndHeapType",                UCHAR),
        ("RequestedFrontEndHeapType",       UCHAR),
        ("FrontEndHeapUsageData",           POINTER_64BIT),
        ("FrontEndHeapMaximumIndex",        USHORT),
        ("FrontEndHeapStatusBitmap",        UCHAR * 129),
        ("InternalFlags",                   UCHAR),
        # HEAP_COUNTERS Counters
        # HEAP_TUNING_PARAMETERS TuningParameters
    ]

# ---- instantiate seeded object (arch from em) ----
def newHeap(arch: int):
    if arch == 64:
        heap = HEAP64()
        heap.Flags = 0x00000002        # HEAP_GROWABLE
        heap.ForceFlags = 0x00000000   # No debugger
        heap.Signature = 0xEEFFEEFF    # Common heap signature
        heap.FrontEndHeap = 0xEEFFEEFF # Arbitrary non-zero value
        heap.FrontEndHeapType = 0x2    # Low-Fragmentation Heap
        heap.RequestedFrontEndHeapType = 0x2    # Low-Fragmentation Heap
    else:
        heap = HEAP32()
        heap.Flags = 0x00000002        # HEAP_GROWABLE
        heap.ForceFlags = 0x00000000   # No debugger
        heap.Signature = 0xEEFFEEFF    # Common heap signature
        heap.FrontEndHeap = 0xEEFFEEFF # Arbitrary non-zero value
        heap.FrontEndHeapType = 0x2    # Low-Fragmentation Heap
        heap.RequestedFrontEndHeapType = 0x2    # Low-Fragmentation Heap
    return heap

def writeHeap(uc, address: int, arch: int):
    heap = newHeap(arch)
    uc.mem_write(address, bytes(heap))
    return heap

def setHeapDebugState(uc, address: int, arch: int, debugged: bool):
    """Set the debug state of an existing heap at the given address"""
    heap = getHeap(uc, address, arch)
    # Update flags based on debug state
    heap.Flags = 0x50000062 if debugged else 0x00000002
    heap.ForceFlags = 0x40000060 if debugged else 0x00000000

    # Write back to memory
    uc.mem_write(address, bytes(heap))
    print(f"DEBUG: sanity check heap at 0x{address:x}: Flags=0x{heap.Flags:x}, ForceFlags=0x{heap.ForceFlags:x}, Signature=0x{heap.Signature:x}")

    return heap

def getHeap(uc, address: int, arch: int):
    if arch == 64:
        buf = uc.mem_read(address, C.sizeof(HEAP64))
        return HEAP64.from_buffer_copy(buf)
    else:
        try:
            uc.mem_read(address, 4)
        except Exception as e:
            print(e)
        buf = uc.mem_read(address, C.sizeof(HEAP32))
        return HEAP32.from_buffer_copy(buf)

def getRTLHeapInfo(uc, heap_address: int, arch: int) -> tuple:
    """
    Read a live heap from emulated memory and extract the fields needed
    to populate an RTL_HEAP_INFORMATION entry.
    Returns (base_address, flags, bytes_allocated, bytes_committed).
    """
    heap = getHeap(uc, heap_address, arch)
    base      = heap_address
    flags     = heap.Flags
    allocated = heap.TotalFreeSize   # best available approximation from HEAP struct
    committed = heap.NumberOfPages * 0x1000
    return base, flags, allocated, committed

###############################################


# ============================================================
# RTL_HEAP_INFORMATION / RTL_PROCESS_HEAPS
# Alias Names: _RTL_HEAP_INFORMATION, _RTL_PROCESS_HEAPS
# Alias Pointer Names: *PRTL_HEAP_INFORMATION, *PRTL_PROCESS_HEAPS
# ============================================================

class RTL_HEAP_INFORMATION32(C.Structure):
    _fields_ = [
        ("BaseAddress",               C.c_uint32),   # 0x00
        ("Flags",                     C.c_uint32),   # 0x04
        ("EntryOverhead",             C.c_uint16),   # 0x08
        ("CreatorBackTraceIndex",     C.c_uint16),   # 0x0A
        ("BytesAllocated",            C.c_uint32),   # 0x0C
        ("BytesCommitted",            C.c_uint32),   # 0x10
        ("NumberOfTags",              C.c_uint32),   # 0x14
        ("NumberOfEntries",           C.c_uint32),   # 0x18
        ("NumberOfPseudoTags",        C.c_uint32),   # 0x1C
        ("PseudoTagGranularity",      C.c_uint32),   # 0x20
        ("Reserved",                  C.c_uint32 * 5), # 0x24
        ("Tags",                      C.c_uint32),   # 0x38
        ("Entries",                   C.c_uint32),   # 0x3C
    ]                                                # 0x40 total

class RTL_HEAP_INFORMATION64(C.Structure):
    _fields_ = [
        ("BaseAddress",               C.c_uint64),   # 0x00
        ("Flags",                     C.c_uint32),   # 0x08
        ("EntryOverhead",             C.c_uint16),   # 0x0C
        ("CreatorBackTraceIndex",     C.c_uint16),   # 0x0E
        ("BytesAllocated",            C.c_uint64),   # 0x10
        ("BytesCommitted",            C.c_uint64),   # 0x18
        ("NumberOfTags",              C.c_uint32),   # 0x20
        ("NumberOfEntries",           C.c_uint32),   # 0x24
        ("NumberOfPseudoTags",        C.c_uint32),   # 0x28
        ("PseudoTagGranularity",      C.c_uint32),   # 0x2C
        ("Reserved",                  C.c_uint32 * 5), # 0x30
        ("Padding",                   C.c_uint32),   # 0x44
        ("Tags",                      C.c_uint64),   # 0x48
        ("Entries",                   C.c_uint64),   # 0x50
    ]                                                # 0x58 total

class RTL_PROCESS_HEAPS32(C.Structure):
    _fields_ = [
        ("NumberOfHeaps",             C.c_uint32),              # 0x00
        ("Reserved",                  C.c_uint32),              # 0x04
        ("Heaps",                     RTL_HEAP_INFORMATION32 * 8), # 0x08
    ]

class RTL_PROCESS_HEAPS64(C.Structure):
    _fields_ = [
        ("NumberOfHeaps",             C.c_uint32),              # 0x00
        ("Reserved",                  C.c_uint32),              # 0x04
        ("Heaps",                     RTL_HEAP_INFORMATION64 * 8), # 0x08
    ]

def getRTLHeapInfo(uc, heap_address, arch):
    from beast.beast.DLLs.emu_helpers.heap import HeapsDict
    process = getattr(uc, 'beastProcess', None)
    registry = process.heaps if process is not None else HeapsDict
    allocationHeap = registry.get(heap_address)
    headerAddress = allocationHeap.headerAddress if allocationHeap is not None else heap_address
    header = getHeap(uc, headerAddress, arch)
    allocated = allocationHeap.usedSize if allocationHeap is not None else header.TotalFreeSize
    committed = allocationHeap.availableSize if allocationHeap is not None else header.NumberOfPages * 0x1000
    return heap_address, int(header.Flags), allocated, committed


def writeRTLProcessHeaps(uc, buffer, arch, heap_address):
    from beast.beast.DLLs.emu_helpers.heap import HeapsDict
    process = getattr(uc, 'beastProcess', None)
    registry = process.heaps if process is not None else HeapsDict
    handles = [heap_address] + [handle for handle in registry if handle != heap_address]
    proc_heaps = RTL_PROCESS_HEAPS64() if arch == 64 else RTL_PROCESS_HEAPS32()
    proc_heaps.NumberOfHeaps = min(len(handles), 8)
    for index, handle in enumerate(handles[:8]):
        base, flags, allocated, committed = getRTLHeapInfo(uc, handle, arch)
        entry = RTL_HEAP_INFORMATION64() if arch == 64 else RTL_HEAP_INFORMATION32()
        entry.BaseAddress = base
        entry.Flags = flags
        entry.EntryOverhead = 16 if arch == 64 else 8
        entry.BytesAllocated = allocated
        entry.BytesCommitted = committed
        proc_heaps.Heaps[index] = entry
    uc.mem_write(buffer, bytes(proc_heaps))
    return sizeof(proc_heaps)

#=====================================================================





######################## START NTQueryInformationProcess#####################
class PROCESS_BASIC_INFORMATION32(C.Structure):
    _fields_ = [
        ("ExitStatus",                   C.c_uint32),  # 0x00  NTSTATUS
        ("PebBaseAddress",               C.c_uint32),  # 0x04  PPEB
        ("AffinityMask",                 C.c_uint32),  # 0x08  ULONG_PTR
        ("BasePriority",                 C.c_int32),   # 0x0C  KPRIORITY (LONG)
        ("UniqueProcessId",              C.c_uint32),  # 0x10  ULONG_PTR
        ("InheritedFromUniqueProcessId", C.c_uint32),  # 0x14  ULONG_PTR
    ]

class PROCESS_BASIC_INFORMATION64(C.Structure):
    _fields_ = [
        ("ExitStatus",                   C.c_uint32),  # 0x00  NTSTATUS
        ("Padding0",                     C.c_uint32),  # 0x04
        ("PebBaseAddress",               C.c_uint64),  # 0x08  PPEB
        ("AffinityMask",                 C.c_uint64),  # 0x10  ULONG_PTR
        ("BasePriority",                 C.c_int32),   # 0x18  KPRIORITY (LONG)
        ("Padding1",                     C.c_uint32),  # 0x1C
        ("UniqueProcessId",              C.c_uint64),  # 0x20  ULONG_PTR
        ("InheritedFromUniqueProcessId", C.c_uint64),  # 0x28  ULONG_PTR
    ]


def writeProcessBasicInformation(uc: Uc, buffer: int, bufferLength: int,
                                  debugged: bool, arch: int,
                                  pebAddress: int, pid: int,
                                  parentPid: int = 0) -> int:
    """
    Write PROCESS_BASIC_INFORMATION into the emulated buffer.
    Returns the number of bytes needed (whether or not the write succeeded),
    so the caller can always pass it straight to ReturnLength.
    """
    from ctypes import sizeof

    if arch == 64:
        pbi    = PROCESS_BASIC_INFORMATION64()
        needed = sizeof(PROCESS_BASIC_INFORMATION64)
    else:
        pbi    = PROCESS_BASIC_INFORMATION32()
        needed = sizeof(PROCESS_BASIC_INFORMATION32)

    print(f"DEBUG: writeProcessBasicInformation at 0x{buffer:x}, arch={arch}, "
          f"debugged={debugged}, peb=0x{pebAddress:x}, pid={pid}, parentPid={parentPid}")

    if buffer == 0 or bufferLength < needed:
        print(f"DEBUG:   Buffer too small: have {bufferLength}, need {needed}")
        return needed

    pbi.ExitStatus                   = 259   # STILL_ACTIVE
    pbi.PebBaseAddress               = pebAddress
    pbi.AffinityMask                 = 0
    pbi.BasePriority                 = 8     # NORMAL_BASE_PRIORITY
    pbi.UniqueProcessId              = pid
    pbi.InheritedFromUniqueProcessId = parentPid

    uc.mem_write(buffer, bytes(pbi))
    print(f"DEBUG:   Wrote {needed} bytes: ExitStatus=0x{pbi.ExitStatus:X}, "
          f"PebBaseAddress=0x{pbi.PebBaseAddress:X}, Pid={pbi.UniqueProcessId}, "
          f"ParentPid={pbi.InheritedFromUniqueProcessId}")

    return needed





######################  START RTLDebugInformation #########################
class RTL_DEBUG_INFORMATION32(C.Structure):
    _fields_ = [
        ("SectionHandleClient", C.c_uint32),
        ("ViewBaseClient", C.c_uint32),
        ("ViewBaseTarget", C.c_uint32),
        ("ViewBaseDelta", C.c_uint32),
        ("EventPairClient", C.c_uint32),
        ("EventPairTarget", C.c_uint32),
        ("TargetProcessId", C.c_uint32),
        ("TargetThreadHandle", C.c_uint32),
        ("Flags", C.c_ulong),
        ("OffsetFree", C.c_uint32),
        ("CommitSize", C.c_uint32),
        ("ViewSize", C.c_uint32),
        ("ViewBaseClientEx", C.c_uint32),
        ("Backtraces", C.c_uint32),
        ("Heaps", C.c_uint32),
        ("Locks", C.c_uint32),
        ("SpecificHeap", C.c_uint32),
        ("TargetProcessHandle", C.c_uint32),
        ("VerifierOptions", C.c_uint32),
        ("ProcessHeap", C.c_uint32),
        ("CriticalSectionHandle", C.c_uint32),
        ("CriticalSectionOwnerThread", C.c_uint32),
        ("Reserved", C.c_uint32 * 4),
    ]

class RTL_DEBUG_INFORMATION64(C.Structure):
    _fields_ = [
        ("SectionHandleClient", C.c_uint64),
        ("ViewBaseClient", C.c_uint64),
        ("ViewBaseTarget", C.c_uint64),
        ("ViewBaseDelta", C.c_uint64),
        ("EventPairClient", C.c_uint64),
        ("EventPairTarget", C.c_uint64),
        ("TargetProcessId", C.c_uint64),
        ("TargetThreadHandle", C.c_uint64),
        ("Flags", C.c_ulong),
        ("OffsetFree", C.c_uint64),
        ("CommitSize", C.c_uint64),
        ("ViewSize", C.c_uint64),
        ("ViewBaseClientEx", C.c_uint64),
        ("Backtraces", C.c_uint64),
        ("Heaps", C.c_uint64),
        ("Locks", C.c_uint64),
        ("SpecificHeap", C.c_uint64),
        ("TargetProcessHandle", C.c_uint64),
        ("VerifierOptions", C.c_uint64),
        ("ProcessHeap", C.c_uint64),
        ("CriticalSectionHandle", C.c_uint64),
        ("CriticalSectionOwnerThread", C.c_uint64),
        ("Reserved", C.c_uint64 * 4),
    ]
    
def newDebugInformation(uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, requested_size: int, em):
    # Default: 4MB (0x400 * 4096)
    PAGE_SIZE = 0x1000
    if requested_size == 0:
        buffer_size = 0x400 * PAGE_SIZE
    else:
        buffer_size = requested_size
            
    # Align to page boundary
    buffer_size = (buffer_size + 0xFFF) & ~0xFFF
    
    # Allocate memory
    buffer_addr = _allocate_debug_memory(uc, em, buffer_size)
            
    if buffer_addr == 0:
        return None, 0
    
    # Initialize structure
    if getattr(em, "arch", 32) == 64:
        debug_info = RTL_DEBUG_INFORMATION64()
        struct_size = C.sizeof(RTL_DEBUG_INFORMATION64)
    else:
        debug_info = RTL_DEBUG_INFORMATION32()
        struct_size = C.sizeof(RTL_DEBUG_INFORMATION32)
        
    debug_info.SectionHandleClient = 0
    debug_info.ViewBaseClient = buffer_addr
    debug_info.ViewBaseTarget = buffer_addr
    debug_info.ViewBaseDelta = 0
    debug_info.EventPairClient = 0
    debug_info.EventPairTarget = 0
    debug_info.TargetProcessId = 0
    debug_info.TargetThreadHandle = 0
    debug_info.Flags = 0
    debug_info.OffsetFree = struct_size
    debug_info.CommitSize = 0x1000
    debug_info.ViewSize = buffer_size
    debug_info.ViewBaseClientEx = buffer_addr
    debug_info.Backtraces = 0
    debug_info.Heaps = 0
    debug_info.Locks = 0
    debug_info.SpecificHeap = 0
    debug_info.TargetProcessHandle = 0
    debug_info.VerifierOptions = 0
    debug_info.ProcessHeap = 0
    debug_info.CriticalSectionHandle = 0
    debug_info.CriticalSectionOwnerThread = 0
    
    return debug_info, buffer_addr

def writeDebugInformation(uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, requested_size: int, em):
    debug_info, buffer_addr = newDebugInformation(uc, eip, esp, export_dict, callAddr, requested_size, em)
    if buffer_addr != 0:
        uc.mem_write(buffer_addr, bytes(debug_info))
    return debug_info, buffer_addr

def readDebugInformation32(uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, debug_buffer_addr:int, em):
    # Read existing buffer
    buffer_data = uc.mem_read(debug_buffer_addr, C.sizeof(RTL_DEBUG_INFORMATION32))
    debug_info = RTL_DEBUG_INFORMATION32.from_buffer_copy(buffer_data)
    return buffer_data, debug_info

def readDebugInformation64(uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, debug_buffer_addr:int, em):
    # Read existing buffer
    buffer_data = uc.mem_read(debug_buffer_addr, C.sizeof(RTL_DEBUG_INFORMATION64))
    debug_info = RTL_DEBUG_INFORMATION64.from_buffer_copy(buffer_data)
    return buffer_data, debug_info

def _allocate_debug_memory(uc: Uc, em, size: int):
    """Allocate memory for debug buffer"""
    aligned_size = (size + 0xFFF) & ~0xFFF
    for test_addr in range(0x20000000, 0x30000000, 0x10000):
        try:
            uc.mem_map(test_addr, aligned_size)
            return test_addr
        except:
            continue
    return 0



class RTL_HEAP_INFORMATION(C.Structure):
    """Single heap information entry"""
    _fields_ = [
        ("BaseAddress", C.c_void_p),
        ("Flags", C.c_ulong),                      
        ("EntryOverhead", C.c_ushort),
        ("CreatorBackTraceIndex", C.c_ushort),
        ("BytesAllocated", C.c_size_t),
        ("BytesCommitted", C.c_size_t),
        ("NumberOfTags", C.c_ulong),
        ("NumberOfEntries", C.c_ulong),
        ("NumberOfPseudoTags", C.c_ulong),
        ("PseudoTagGranularity", C.c_ulong),
        ("Reserved", C.c_ulong * 5),
        ("Tags", C.c_void_p),
        ("Entries", C.c_void_p)
    ]
    


class RTL_PROCESS_HEAPS(C.Structure):
    """Container for all heaps in the process"""
    _fields_ = [
        ("NumberOfHeaps", ULONG),
        ("Heaps", RTL_HEAP_INFORMATION * 1)  # Variable length
    ]
    


class RTL_PROCESS_LOCK_INFORMATION(C.Structure):
    """Information about a single lock"""
    _fields_ = [
        ("Address", C.c_void_p),
        ("Type", C.c_ushort),
        ("CreatorBackTraceIndex", C.c_ushort),
        ("OwningThread", C.c_void_p),
        ("LockCount", C.c_long),
        ("ContentionCount", ULONG),
        ("EntryCount", ULONG),
        ("RecursionCount", C.c_long),
        ("NumberOfWaitingShared", ULONG),
        ("NumberOfWaitingExclusive", ULONG),
    ]
    


class RTL_PROCESS_LOCKS(C.Structure):
    """Container for all locks in the process"""
    _fields_ = [
        ("NumberOfLocks", ULONG),
        ("Locks", RTL_PROCESS_LOCK_INFORMATION * 1)  # Variable length
    ]
    

#################################  END EventPairHandles ############################################


# ============================================================
# MEMORYSTATUSEX
# ============================================================

class MEMORYSTATUSEX(C.Structure):
    types = ['DWORD', 'DWORD', 'DWORDLONG', 'DWORDLONG', 'DWORDLONG', 'DWORDLONG', 'DWORDLONG', 'DWORDLONG', 'DWORDLONG']
    lookUps = {}
    _fields_ = [
        ("dwLength",                C.c_int32), # DWORD
        ("dwMemoryLoad",            C.c_int32), # DWORD
        ("ullTotalPhys",            C.c_int64), # DWORDLONG
        ("ullAvailPhys",            C.c_int64), # DWORDLONG
        ("ullTotalPageFile",        C.c_int64), # DWORDLONG
        ("ullAvailPageFile",        C.c_int64), # DWORDLONG
        ("ullTotalVirtual",         C.c_int64), # DWORDLONG
        ("ullAvailVirtual",         C.c_int64), # DWORDLONG
        ("ullAvailExtendedVirtual", C.c_int64)  # DWORDLONG
    ]

# ======================================================
# SMBIOS Data
# ======================================================

class RawSMBIOSData(C.Structure):
    _fields_ = [
        ('Used20CallingMethod', UBYTE),
        ('SMBIOSMajorVersion',  UBYTE),
        ('SMBIOSMinorVersion',  UBYTE),
        ('DmiRevsion',          UBYTE),
        ('Length',              DWORD),
        # data gets appended
    ]

# SMBIOS Standard: https://www.dmtf.org/sites/default/files/standards/documents/DSP0134_3.3.0.pdf

class SMBIOS_Header(C.Structure):
    _pack_ = 1
    _fields_ = [
        ("type",   UBYTE), # BYTE : 00h
        ("length", UBYTE), # BYTE : 01h
        ("handle", C.c_uint16) # WORD : 02h
    ]

class SMBIOS_BIOSInfo(C.Structure):
    """Type 0"""
    strings = []

    _pack_ = 1
    _anonymous_ = ('header',)
    _fields_ = [
        ('header',                SMBIOS_Header),
        ('vendor',                UBYTE), # STRING
        ('version',               UBYTE), # STRING
        ('start_address_segment', WORD),
        ('release_date',          UBYTE), # STRING
        ('rom_size',              UBYTE),
        ('characteristics',       QWORD),
    ]

class SMBIOS_SystemInfo(C.Structure):
    """Type 1"""
    strings = []

    _pack_ = 1
    _anonymous_ = ('header',)
    _fields_ = [
        ('header',        SMBIOS_Header),
        ('manufacturer',  UBYTE), # STRING
        ('product_name',  UBYTE), # STRING
        ('version',       UBYTE), # STRING
        ('serial_number', UBYTE), # STRING
    ]

class SMBIOS_BaseboardInfo(C.Structure):
    """Type 2; Optional"""
    strings = []

    _pack_ = 1
    _anonymous_ = ('header',)
    _fields_ = [
        ('header',           SMBIOS_Header),
        ('manufacturer',     UBYTE), # STRING
        ('product_name',     UBYTE), # STRING
        ('version',          UBYTE), # STRING
        ('serial_number',    UBYTE), # STRING
        ('asset_tag',        UBYTE), # STRING
        ('feature_flags',    UBYTE), # Bit Field
        ('chassis_location', UBYTE), # STRING
        ('chassis_handle',   WORD),
        ('board_type',       UBYTE), # Enum
    ]

class SMBIOS_SystemEnclosure(C.Structure):
    """Type 3"""
    strings = []

    _pack_ = 1
    _anonymous_ = ('header',)
    _fields_ = [
        ('header',           SMBIOS_Header),
        ('manufacturer',     UBYTE), # STRING
        ('enclosure_type',   UBYTE),
        ('version',          UBYTE), # STRING
        ('serial_number',    UBYTE), # STRING
        ('asset_tag',        UBYTE), # STRING
    ]

class SMBIOS_ProcessorInfo(C.Structure):
    """Type 4"""
    strings = []

    _pack_ = 1
    _anonymous_ = ('header',)
    _fields_ = [
        ('header',             SMBIOS_Header),
        ('socket_designation', UBYTE), # STRING
        ('processor_type',     UBYTE), # enum
        ('processor_family',   UBYTE), # enum
        ('manufacturer',       UBYTE), # STRING
        ('processor_id',       QWORD),
        ('version',            UBYTE), # STRING
        ('voltage',            UBYTE),
        ('external_clock',     WORD),  # MHz
        ('max_speed',          WORD),  # MHz
        ('current_speed',      WORD),  # MHz
        ('status',             UBYTE), # bit field
        ('processor_upgrade',  UBYTE), # enum
    ]

class SMBIOS_CacheInformation(C.Structure):
    """Type 7"""
    strings = []

    _pack_ = 1
    _anonymous_ = ('header',)
    _fields_ = [
        ('header',              SMBIOS_Header),
        ('socket_designation',  UBYTE), # STRING
        ('configuration',       WORD),
        ('max_size',            WORD),
        ('installed_size',      WORD),
        ('supported_sram_type', WORD), # bit field
        ('current_sram_type',   WORD), # Bit field
    ]

class SMBIOS_SystemSlots(C.Structure):
    """Type 9"""
    strings = []

    _pack_ = 1
    _anonymous_ = ('header',)
    _fields_ = [
        ('header',            SMBIOS_Header),
        ('slot_designation',  UBYTE), # STRING
        ('slot_type',         UBYTE), # enum
        ('bus_width',         UBYTE), # enum
        ('current_usage',     UBYTE), # enum
        ('slot_length',       UBYTE), # enum
        ('slot_id',           WORD),
        ('characteristics',   UBYTE), # bit field
    ]

class SMBIOS_CoolingDevice(C.Structure):
    """Type 27"""
    strings = []

    _pack_ = 1
    _anonymous_ = ('header',)
    _fields_ = [
        ('header',                    SMBIOS_Header),
        ('temperature_probe_handle',  WORD),
        ('device_type_and_status',    UBYTE), # bitfield
        ('cooling_unit_group',        UBYTE),
        ('oem_defined',               DWORD)
    ]


# ============================================================
# Service Status Structures
# ============================================================

class SERVICE_STATUS_PROCESS(C.Structure):
    types = ['DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD']
    error_codes = ReverseLookUps.ErrorCodes | {0: "NO_ERROR"}
    lookUps = {0: ReverseLookUps.Service.TYPE, 1: ReverseLookUps.Service.STATE, 2: ReverseLookUps.Service.ACCEPTED_CONTROLS, 3: error_codes, 4: error_codes, 8: ReverseLookUps.Service.SERVICE_FLAGS}
    _fields_ = [
        ("dwServiceType",               DWORD),
        ("dwCurrentState",              DWORD),
        ("dwControlsAccepted",          DWORD),
        ("dwWin32ExitCode",             DWORD),
        ("dwServiceSpecificExitCode",   DWORD),
        ("dwCheckPoint",                DWORD),
        ("dwWaitHint",                  DWORD),
        ("dwProcessId",                 DWORD),
        ("dwServiceFlags",              DWORD),
    ]

class ENUM_SERVICE_STATUS_PROCESSA:
    class ARCH32(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['LPSTR', 'LPSTR', 'SERVICE_STATUS_PROCESS']
        lookUps = {}

        lpServiceName: LPSTR_32BIT
        lpDisplayName: LPSTR_32BIT
        ServiceStatusProcess: SERVICE_STATUS_PROCESS

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))

    class ARCH64(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['LPSTR', 'LPSTR', 'SERVICE_STATUS_PROCESS']
        lookUps = {}

        lpServiceName: LPSTR_64BIT
        lpDisplayName: LPSTR_64BIT
        ServiceStatusProcess: SERVICE_STATUS_PROCESS

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))

class ENUM_SERVICE_STATUS_PROCESSW:
    class ARCH32(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['LPWSTR', 'LPWSTR', 'SERVICE_STATUS_PROCESS']
        lookUps = {}

        lpServiceName: LPWSTR_32BIT
        lpDisplayName: LPWSTR_32BIT
        ServiceStatusProcess: SERVICE_STATUS_PROCESS

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))

    class ARCH64(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['LPWSTR', 'LPWSTR', 'SERVICE_STATUS_PROCESS']
        lookUps = {}

        lpServiceName: LPWSTR_64BIT
        lpDisplayName: LPWSTR_64BIT
        ServiceStatusProcess: SERVICE_STATUS_PROCESS

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))

# ============================================================
# DeviceIoCtrl Structures
# ============================================================

LARGE_INTEGER = C.c_int64 # Signed 64-bit integer

class GET_LENGTH_INFORMATION(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
    types = ['LARGE_INTEGER']
    lookUps = {}

    Length: LARGE_INTEGER

    def writeToMemory(self, uc: Uc, address: int):
        uc.mem_write(address, bytes(self))

class DISK_GEOMETRY(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
    types = ['LARGE_INTEGER', 'MEDIA_TYPE', 'DWORD', 'DWORD', 'DWORD']
    lookUps = {1: ReverseLookUps.MEDIA_TYPE}

    Cylinders: LARGE_INTEGER
    MediaType: DWORD # MEDIA_TYPE
    TracksPerCylinder: DWORD
    SectorsPerTrack: DWORD
    BytesPerSector: DWORD

    def writeToMemory(self, uc: Uc, address: int):
        uc.mem_write(address, bytes(self))

class DISK_GEOMETRY_EX(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
    types = ['DISK_GEOMETRY', 'LARGE_INTEGER']
    lookUps = {1: ReverseLookUps.MEDIA_TYPE}

    Geometry: DISK_GEOMETRY
    DiskSize: LARGE_INTEGER

    def writeToMemory(self, uc: Uc, address: int):
        uc.mem_write(address, bytes(self))

class STORAGE_READ_CAPACITY(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
    types = ['ULONG', 'ULONG', 'ULONG', 'LARGE_INTEGER', 'LARGE_INTEGER']
    lookUps = {1: ReverseLookUps.MEDIA_TYPE}

    Version: ULONG
    Size: ULONG
    BlockLength: ULONG
    NumberOfBlocks: LARGE_INTEGER
    DiskLength: LARGE_INTEGER

    def writeToMemory(self, uc: Uc, address: int):
        uc.mem_write(address, bytes(self))


# ============================================================
# KUSER_SHARED_DATA Structures
# ============================================================

class KSYSTEM_TIME(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
    _pack_ = 4

    LowPart: ULONG
    High1Time: LONG
    High2Time: LONG

    def from_time(self, time: int):
        lowpart = time & 0xFFFF_FFFF
        highpart = (time & 0xFFFF_FFFF_0000_0000) >> 32

        self.LowPart = lowpart
        self.High1Time = highpart
        self.High2Time = highpart

PROCESSOR_FEATURE_MAX = 64

class KUSER_SHARED_DATA(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
    _pack_ = 0

    types = []
    lookUps = {}

    @classmethod
    def create_page_buffer(cls, enabledXState=3):
        base_buffer = bytearray(4096)
        shared_data = cls.from_buffer(base_buffer)
        shared_data._buffer = base_buffer
        if enabledXState not in (3, 7):
            raise ValueError('unsupported Haswell XSTATE mask')
        areaSize = 832 if enabledXState & 4 else 576
        struct.pack_into('<QQII', base_buffer, 0x3d8, enabledXState, enabledXState, areaSize, 1)
        struct.pack_into('<IIII', base_buffer, 0x3f0, 0, 160, 160, 256)
        struct.pack_into('<IIII', base_buffer, 0x600, areaSize, 160, 256, 256 if enabledXState & 4 else 0)
        if enabledXState & 4:
            struct.pack_into('<II', base_buffer, 0x400, 576, 256)

        return shared_data

    def set_static_fields(self):
        from ...modules import giveOsMajorMinorVersions
        from ...parseconf import Configuration

        self.NtMajorVersion, self.NtMinorVersion, buildNumHex = giveOsMajorMinorVersions()

        self.NtBuildNumber = int(buildNumHex, base=16)

        self.TickCountLowDeprecated = 0
        self.TickCountMultiplier = 0x0FA00000

        self.ActiveConsoleId = 1
        self.FullNumberOfPhysicalPages = emuSimVals.RAM // 4096
        self.NumberOfPhysicalPages = min(self.FullNumberOfPhysicalPages, 0xFFFF_FFFF)

        self.TestRetInstruction = 0xC3

        self.BootId = 457 # Arbitrarily chosen high value

        self.TimeZoneId = 0 # TIME_ZONE_ID_UNKNOWN

        self.NtProductType = 1 # NtProductWinNt: client OS
        self.ProductTypeIsValid = 1

        self.SharedDataFlags = 0x18e

        self.UnparkedProcessorCount = self.ActiveProcessorCount = emuSimVals.logicalProcessorCount
        self.ActiveGroupCount = 1

        for i in range(0, PROCESSOR_FEATURE_MAX):
            self.ProcessorFeatures[i] = 1

        self.ConsoleSessionForegroundProcessId = emuSimVals.getCurrentProcessId()
        self.EnclaveFeatureMask[0] = 0x100

        tz = Configuration().simulatedValues_timezone
        tz_hour, tz_min = tz[1:].split(":")
        tz_hour, tz_min = int(tz_hour), int(tz_min)

        tz_bias = int((tz_hour * 60 + tz_min) * 6e+8)

        if tz[0] == "+":
            tz_bias *= -1 # The sign is intentionally inversed because the bias is subtracted from SystemTime

        self.TimeZoneBias.from_time(tz_bias)

        # EnclaveFeatureMask ; low priority

        #
        # Less anti-analysis important
        #

        self.ImageNumberLow = self.ImageNumberHigh = 0x8664
        systemRoot = "C:\\WINDOWS\0".encode('utf-16-le')
        C.memmove(C.addressof(self) + type(self).NtSystemRoot.offset, systemRoot, len(systemRoot))
        self.MaxStackTraceDepth = 0
        self.CryptoExponent = 0
        self.LargePageMinimum = 0x200000
        self.AitSamplingValue = 0
        self.AppCompatFlag = 0
        self.RNGSeedVersion = 0x1e
        self.GlobalValidationRunlevel = 0
        self.TimeZoneBiasStamp = 6
        self.Reserved0[0] = 0
        self.NativeProcessorArchitecture = 9
        self.MaximumUserModeAddressDeprecated = 0x7ffeffff
        self.SystemRangeStartDeprecated = 0x80000000
        self.TimeSlip = 0
        self.AlternativeArchitecture = 0
        self.SystemExpirationDate = 0
        self.SuiteMask = 0x110
        self.MitigationPolicies = 0xa
        self.CyclesPerYield = 0x6b
        self.DismountCount = 0
        self.ComPlusPackage = 1 # Causes system to run suitable 32-bit programs as native 64-bit processes
        self.SafeBootMode = 0
        self.VirtualizationFlags = 0
        self.Reserved12[0] = self.Reserved12[1] = 0
        self.DataFlagsPad[0] = 0
        self.QpcFrequency = 10000000
        self.SystemCall = 0
        self.Reserved2 = 0
        self.SystemCallPad[0] = 0
        self.TickCountPad[0] = 0
        self.Cookie = 0x6337176e
        self.CookiePad[0] = 0
        self.TimeUpdateLock = 0x5d4b20

        self.QpcSystemTimeIncrement = 0x8000_7571_3125_e893
        self.QpcInterruptTimeIncrement = 0x8000_0000_0000_0000

        self.QpcSystemTimeIncrementShift = 1
        self.QpcInterruptTimeIncrementShift = 1

        self.TelemetryCoverageRound = 1

        for i in range(0,0x10):
            self.UserModeGlobalLogger[i] = 0x0

        self.ImageFileExecutionOptions = 0

        self.LangGenerationCount = 1
        self.Reserved4 = 0
        self.InterruptTimeBias = 0x0000_003b_80c4_8214
        self.QpcBias = 0x0000_003b_797a_765e
        self.QpcData = 0x83
        self.TimeZoneBiasEffectiveStart = 0x01dc_f7df_4fee_8271
        self.TimeZoneBiasEffectiveEnd = 0x01dd_69ce_9c73_d800



    def update_dynamic_fields(self, emu: EMU):
        self.InterruptTime.from_time(emu.currentTimeSinceBootNs() // 100)
        self.SystemTime.from_time(emu.currentTimeNs() // 100)

        tc = (emu.currentTimeTicks() << 0x18) // self.TickCountMultiplier
        self.TickCount.from_time(tc)
        self.LastSystemRITEventTickCount = tc # Just assume that there is always user input

        self.KdDebuggerEnabled = 3 if emuSimVals.kernelDebuggerPresent else 0

        # BaselineSystemTimeQpc
        # BaselineInterruptTimeQpc



    #
    # Current low 32-bit of tick count and tick count multiplier.
    #
    # N.B. The tick count is updated each time the clock ticks.
    #

    TickCountLowDeprecated : ULONG
    TickCountMultiplier : ULONG

    #
    # Current 64-bit interrupt time in 100ns units.
    #

    InterruptTime : KSYSTEM_TIME

    #
    # Current 64-bit system time in 100ns units.
    #

    SystemTime : KSYSTEM_TIME

    #
    # Current 64-bit time zone bias.
    #

    TimeZoneBias : KSYSTEM_TIME

    #
    # Support image magic number range for the host system.
    #
    # N.B. This is an inclusive range.
    #

    ImageNumberLow : USHORT
    ImageNumberHigh : USHORT

    #
    # Copy of system root in unicode.
    #
    # N.B. This field must be accessed via the RtlGetNtSystemRoot API for
    #      an accurate result.
    #

    NtSystemRoot : (WCHAR if sizeof(WCHAR) == 2 else C.c_uint16) * 260

    #
    # Maximum stack trace depth if tracing enabled.
    #

    MaxStackTraceDepth : ULONG

    #
    # Crypto exponent value.
    #

    CryptoExponent : ULONG

    #
    # Time zone ID.
    #

    TimeZoneId : ULONG

    #
    # Minimum size of a large page on the system, in bytes.
    #
    # N.B. Returned by GetLargePageMinimum() function.
    #

    LargePageMinimum : ULONG

    #
    # This value controls the Application Impact Telemetry (AIT) Sampling rate.
    #
    # This value determines how frequently the system records AIT events,
    # which are used by the Application Experience and compatibility
    # subsystems to evaluate application behavior, performance, and
    # potential compatibility issues.
    #
    # Lower values increase sampling frequency, while higher values reduce it.
    # The kernel updates this field as part of its internal telemetry and
    # heuristics logic.
    #

    AitSamplingValue : ULONG

    #
    # This value controls Application Compatibility (AppCompat) switchback processing.
    #

    AppCompatFlag : ULONG

    #
    # Current Kernel Root RNG state seed version
    #

    RNGSeedVersion : ULONGLONG

    #
    # This value controls assertion failure handling.
    #
    # Historically (prior to Windows 10), this value was also used by
    # Code Integrity (CI), AppLocker, and related security components to
    # determine the minimum validation requirements for executable images,
    # drivers, and privileged operations.
    #
    # In modern Windows versions, this field is used primarily by the kernel's
    # diagnostic and validation infrastructure to decide how assertion failures
    # should be handled (e.g., logging, debugger break-in, or bugcheck).

    GlobalValidationRunlevel : ULONG

    #
    # Monotonic stamp incremented by the kernel whenever the system's
    # time zone bias value changes.
    #
    # N.B. This field must be accessed via the RtlGetSystemTimeAndBias API for
    #      an accurate result.
    # This value is read before and after accessing the bias fields to determine
    # whether the time zone data changed during the read. If the stamp differs,
    # the caller must re-read the bias values to ensure consistency.
    #

    TimeZoneBiasStamp : LONG

    #
    # The shared collective build number undecorated with C or F.
    # GetVersionEx hides the real number
    #

    NtBuildNumber : ULONG

    #
    # Product type.
    #
    # N.B. This field must be accessed via the RtlGetNtProductType API for
    #      an accurate result.
    #

    NtProductType : ULONG
    ProductTypeIsValid : UCHAR
    Reserved0 : UCHAR * 1

    #
    # Native hardware processor architecture of the running system.
    #
    # N.B. User-mode components read this field to determine the true system
    # architecture, especially in WOW64 scenarios where the process architecture
    # differs from the native one.
    #

    NativeProcessorArchitecture : USHORT

    #
    # The NT Version.
    #
    # N. B. Note that each process sees a version from its PEB, but if the
    #       process is running with an altered view of the system version,
    #       the following two fields are used to correctly identify the
    #       version
    #

    NtMajorVersion : ULONG
    NtMinorVersion : ULONG

    #
    # Processor features.
    #

    ProcessorFeatures : UCHAR * PROCESSOR_FEATURE_MAX

    #
    # Reserved fields - do not use.
    #

    MaximumUserModeAddressDeprecated : ULONG # Deprecated, use SystemBasicInformation instead.
    SystemRangeStartDeprecated : ULONG # Deprecated, use SystemRangeStartInformation instead.

    #
    # Time slippage while in debugger.
    #

    TimeSlip : ULONG

    #
    # Alternative system architecture, e.g., NEC PC98xx on x86.
    #

    AlternativeArchitecture : ULONG

    #
    # Boot sequence, incremented for each boot attempt by the OS loader.
    #

    BootId : ULONG

    #
    # If the system is an evaluation unit, the following field contains the
    # date and time that the evaluation unit expires. A value of 0 indicates
    # that there is no expiration. A non-zero value is the UTC absolute time
    # that the system expires.
    #

    SystemExpirationDate : LARGE_INTEGER

    #
    # Suite support.
    #
    # N.B. This field must be accessed via the RtlGetSuiteMask API for
    #      an accurate result.
    #

    SuiteMask : ULONG

    #
    # TRUE if a kernel debugger is connected/enabled.
    #

    KdDebuggerEnabled : UCHAR

    #
    # Mitigation policies.
    #

    MitigationPolicies : UCHAR

    #
    # Measured duration of a single processor yield, in cycles. This is used by
    # lock packages to determine how many times to spin waiting for a state
    # change before blocking.
    #

    CyclesPerYield : USHORT

    #
    # Current console session Id. Always zero on non-TS systems.
    #
    # N.B. This field must be accessed via the RtlGetActiveConsoleId API for an
    #      accurate result.
    #

    ActiveConsoleId : ULONG

    #
    # Force-dismounts cause handles to become invalid. Rather than always
    # probe handles, a serial number of dismounts is maintained that clients
    # can use to see if they need to probe handles.
    #

    DismountCount : ULONG

    #
    # This field indicates the status of the 64-bit COM+ package on the
    # system. It indicates whether the Intermediate Language (IL) COM+
    # images need to use the 64-bit COM+ runtime or the 32-bit COM+ runtime.
    #

    ComPlusPackage : ULONG

    #
    # Time in tick count for system-wide last user input across all terminal
    # sessions. For MP performance, it is not updated all the time (e.g. once
    # a minute per session). It is used for idle detection.
    #

    LastSystemRITEventTickCount : ULONG

    #
    # Number of physical pages in the system. This can dynamically change as
    # physical memory can be added or removed from a running system.  This
    # cell is too small to hold the non-truncated value on very large memory
    # machines so code that needs the full value should access
    # FullNumberOfPhysicalPages instead.
    #

    NumberOfPhysicalPages : ULONG

    #
    # True if the system was booted in safe boot mode.
    #

    SafeBootMode : UCHAR

    #
    # Virtualization flags.
    #

    VirtualizationFlags : UCHAR

    #
    # Reserved (available for reuse).
    #

    Reserved12 : UCHAR * 2

    #
    # This is a packed bitfield that contains various flags concerning
    # the system state. They must be manipulated using interlocked
    # operations.
    #
    # N.B. DbgMultiSessionSku must be accessed via the RtlIsMultiSessionSku
    #      API for an accurate result
    #

    SharedDataFlags : ULONG

    #
    # Reserved padding field to preserve structure alignment and compatibility.
    #

    DataFlagsPad : ULONG * 1

    #
    # Depending on the processor, the code for fast system call will differ,
    # Stub code is provided pointers below to access the appropriate code.
    #
    # N.B. The following field is only used on 32-bit systems.
    #

    TestRetInstruction : ULONGLONG

    #
    # Query-performance counter (QPC) frequency, in counts per second.
    #
    # N.B. This value represents the fixed frequency of the system's high-resolution
    # performance counter. It is used by user-mode time routines to convert QPC
    # ticks into elapsed time without requiring a system call. The frequency is
    # constant for the lifetime of the system and reflects the hardware or
    # virtualized timer source selected by the kernel.
    #

    QpcFrequency : LONGLONG

    #
    # On AMD64, this value is initialized to a nonzero value if the system
    # operates with an altered view of the system service call mechanism.
    #

    SystemCall : ULONG

    #
    # Reserved field - do not use. Used to be UserCetAvailableEnvironments.
    #

    Reserved2 : ULONG

    #
    # Full 64 bit version of the number of physical pages in the system.
    # This can dynamically change as physical memory can be added or removed
    # from a running system.
    #

    FullNumberOfPhysicalPages : ULONGLONG

    #
    # Reserved, available for reuse.
    #

    SystemCallPad : ULONGLONG * 1

    #
    # The 64-bit tick count.
    #

    TickCount : KSYSTEM_TIME
    #TickCountQuad : ULONG64

    TickCountPad : ULONG * 1

    #
    # Cookie for encoding pointers system wide.
    #

    Cookie : ULONG
    CookiePad : ULONG * 1

    #
    # Client id of the process having the focus in the current
    # active console session id.
    #
    # N.B. This field must be accessed via the
    #      RtlGetConsoleSessionForegroundProcessId API for an accurate result.
    #

    ConsoleSessionForegroundProcessId : LONGLONG

    #
    # N.B. The following data is used to implement the precise time
    #      services. It is aligned on a 64-byte cache-line boundary and
    #      arranged in the order of typical accesses.
    #
    # Placeholder for the (internal) time update lock.
    #

    TimeUpdateLock : ULONGLONG

    #
    # The performance counter value used to establish the current system time.
    #

    BaselineSystemTimeQpc : ULONGLONG

    #
    # The performance counter value used to compute the last interrupt time.
    #

    BaselineInterruptTimeQpc : ULONGLONG

    #
    # The scaled number of system time seconds represented by a single
    # performance count (this value may vary to achieve time synchronization).
    #

    QpcSystemTimeIncrement : ULONGLONG

    #
    # The scaled number of interrupt time seconds represented by a single
    # performance count (this value is constant after the system is booted).
    #

    QpcInterruptTimeIncrement : ULONGLONG

    #
    # The scaling shift count applied to the performance counter system time
    # increment.
    #

    QpcSystemTimeIncrementShift : UCHAR

    #
    # The scaling shift count applied to the performance counter interrupt time
    # increment.
    #

    QpcInterruptTimeIncrementShift : UCHAR

    #
    # The count of unparked processors.
    #

    UnparkedProcessorCount : USHORT

    #
    # A bitmask of enclave features supported on this system.
    #
    # N.B. This field must be accessed via the RtlIsEnclaveFeaturePresent API for an
    #      accurate result.
    #

    EnclaveFeatureMask : ULONG * 4

    #
    # Current coverage round for telemetry based coverage.
    #

    TelemetryCoverageRound : ULONG

    #
    # The following field is used for ETW user mode global logging
    # (UMGL).
    #

    UserModeGlobalLogger : USHORT * 16

    #
    # Settings that can enable the use of Image File Execution Options
    # from HKCU in addition to the original HKLM.
    #

    ImageFileExecutionOptions : ULONG

    #
    # Generation of the kernel structure holding system language information
    #

    LangGenerationCount : ULONG

    #
    # Reserved (available for reuse).
    #

    Reserved4 : ULONGLONG

    #
    # Current 64-bit interrupt time bias in 100ns units.
    #

    InterruptTimeBias : ULONGLONG

    #
    # Current 64-bit performance counter bias, in performance counter units
    # before the shift is applied.
    #

    QpcBias : ULONGLONG

    #
    # Number of active logical processors.
    #

    ActiveProcessorCount : ULONG

    #
    # Number of active processor groups.
    #
    # N.B. This value is volatile because group membership and processor
    # availability may change dynamically due to hot-add, hot-remove,
    # or power management events.
    #

    ActiveGroupCount : UCHAR

    #
    # Reserved (available for re-use).
    #

    Reserved9 : UCHAR

    QpcData : USHORT

    #
    # Reserved for future use.
    #

    TimeZoneBiasEffectiveStart : LARGE_INTEGER
    TimeZoneBiasEffectiveEnd : LARGE_INTEGER


# ============================================================
# RTL_USER_PROCESS_PARAMETERS Structure
# ============================================================

class CURDIR:
    class ARCH32(UcStructure, metaclass=StructFieldsFromTypeHints):
        types = ['UNICODE_STRING', 'HANDLE']
        lookUps = {}

        DosPath: UNICODE_STRING.ARCH32
        Handle: HANDLE_32BIT

    class ARCH64(UcStructure, metaclass=StructFieldsFromTypeHints):
        types = ['UNICODE_STRING', 'HANDLE']
        lookUps = {}

        DosPath: UNICODE_STRING.ARCH64
        Handle: HANDLE_64BIT

RTL_MAX_DRIVE_LETTERS = 32

class RTL_DRIVE_LETTER_CURDIR:
    class ARCH32(UcStructure, metaclass=StructFieldsFromTypeHints):
        types = ['USHORT', 'USHORT', 'ULONG', 'STRING']
        lookUps = {}

        Flags:     USHORT
        Length:    USHORT
        TimeStamp: ULONG
        DosPath:   STRING.ARCH32

    class ARCH64(UcStructure, metaclass=StructFieldsFromTypeHints):
        types = ['USHORT', 'USHORT', 'ULONG', 'STRING']
        lookUps = {}

        Flags:     USHORT
        Length:    USHORT
        TimeStamp: ULONG
        DosPath:   STRING.ARCH64

class RTL_USER_PROCESS_PARAMETERS:

    class ARCH32(UcStructure, metaclass=StructFieldsFromTypeHints):
            MaximumLength: ULONG
            Length: ULONG

            Flags: ULONG
            DebugFlags: ULONG

            ConsoleHandle: HANDLE_32BIT
            ConsoleFlags: ULONG
            StandardInput: HANDLE_32BIT
            StandardOutput: HANDLE_32BIT
            StandardError: HANDLE_32BIT

            CurrentDirectory: CURDIR.ARCH32
            DllPath: UNICODE_STRING.ARCH32
            ImagePathName: UNICODE_STRING.ARCH32
            CommandLine: UNICODE_STRING.ARCH32
            Environment: PVOID_32BIT

            StartingX: ULONG
            StartingY: ULONG
            CountX: ULONG
            CountY: ULONG
            CountCharsX: ULONG
            CountCharsY: ULONG
            FillAttribute: ULONG

            WindowFlags: ULONG
            ShowWindowFlags: ULONG
            WindowTitle: UNICODE_STRING.ARCH32
            DesktopInfo: UNICODE_STRING.ARCH32
            ShellInfo: UNICODE_STRING.ARCH32
            RuntimeData: UNICODE_STRING.ARCH32
            CurrentDirectories: RTL_DRIVE_LETTER_CURDIR.ARCH32*RTL_MAX_DRIVE_LETTERS

            EnvironmentSize: ULONG_PTR_32BIT
            EnvironmentVersion: ULONG_PTR_32BIT

            PackageDependencyData: PVOID_32BIT
            ProcessGroupId: ULONG
            LoaderThreads: ULONG
            RedirectionDllName: UNICODE_STRING.ARCH32
            HeapPartitionName: UNICODE_STRING.ARCH32
            DefaultThreadpoolCpuSetMasks: PULONGLONG_32BIT
            DefaultThreadpoolCpuSetMaskCount: ULONG
            DefaultThreadpoolThreadMaximum: ULONG
            HeapMemoryTypeMask: ULONG

    class ARCH64(UcStructure, metaclass=StructFieldsFromTypeHints):
            MaximumLength: ULONG
            Length: ULONG

            Flags: ULONG
            DebugFlags: ULONG

            ConsoleHandle: HANDLE_64BIT
            ConsoleFlags: ULONG
            StandardInput: HANDLE_64BIT
            StandardOutput: HANDLE_64BIT
            StandardError: HANDLE_64BIT

            CurrentDirectory: CURDIR.ARCH64
            DllPath: UNICODE_STRING.ARCH64
            ImagePathName: UNICODE_STRING.ARCH64
            CommandLine: UNICODE_STRING.ARCH64
            Environment: PVOID_64BIT

            StartingX: ULONG
            StartingY: ULONG
            CountX: ULONG
            CountY: ULONG
            CountCharsX: ULONG
            CountCharsY: ULONG
            FillAttribute: ULONG

            WindowFlags: ULONG
            ShowWindowFlags: ULONG
            WindowTitle: UNICODE_STRING.ARCH64
            DesktopInfo: UNICODE_STRING.ARCH64
            ShellInfo: UNICODE_STRING.ARCH64
            RuntimeData: UNICODE_STRING.ARCH64
            CurrentDirectories: RTL_DRIVE_LETTER_CURDIR.ARCH64*RTL_MAX_DRIVE_LETTERS

            EnvironmentSize: ULONG_PTR_64BIT
            EnvironmentVersion: ULONG_PTR_64BIT

            PackageDependencyData: PVOID_64BIT
            ProcessGroupId: ULONG
            LoaderThreads: ULONG
            RedirectionDllName: UNICODE_STRING.ARCH64
            HeapPartitionName: UNICODE_STRING.ARCH64
            DefaultThreadpoolCpuSetMasks: PULONGLONG_64BIT
            DefaultThreadpoolCpuSetMaskCount: ULONG
            DefaultThreadpoolThreadMaximum: ULONG
            HeapMemoryTypeMask: ULONG

def hexdump(buf: bytes, width: int = 16) -> str:
    lines = []
    for off in range(0, len(buf), width):
        chunk = buf[off:off+width]
        hexpart = " ".join(f"{b:02X}" for b in chunk)
        # group in 8s for readability
        if len(chunk) > 8:
            hexpart = " ".join([hexpart[:8*3-1], hexpart[8*3:]])
        ascpart = "".join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
        lines.append(f"{off:08X}  {hexpart:<{width*3+1}}  |{ascpart}|")
    return "\n".join(lines)

# Generic: choose word_size=4 or 8
def dumpWords(buf: bytes, word_size: int = 4):
    if word_size not in (4, 8):
        raise ValueError("word_size must be 4 or 8")
    fmt   = "<I" if word_size == 4 else "<Q"
    width = 8    if word_size == 4 else 16
    trunc = (len(buf) // word_size) * word_size
    return [f"0x{w:0{width}X}" for (w,) in struct.iter_unpack(fmt, buf[:trunc])]

def dumpStruct(obj: C.Structure, wordSize: Optional[int] = None) -> str:
    print("dumpStruct")
    cls  = obj.__class__
    size = C.sizeof(obj)
    buf  = C.string_at(C.addressof(obj), size)
    if wordSize is None:
        wordSize = 8 if any(C.sizeof(t) == 8 for _, t in cls._fields_) else 4

    lines = [f"{cls.__name__}  size=0x{size:02X} ({size} bytes)", "Fields:"]
    for name, ftype in cls._fields_:
        off   = getattr(cls, name).offset
        fsize = C.sizeof(ftype)
        val   = getattr(obj, name)

        if ftype in SIGNED:
            bits = fsize * 8
            mask = (1 << bits) - 1
            desc = f"{val}  (0x{(val & mask):0{fsize*2}X})"
        elif ftype in UNSIGNED:
            desc = f"0x{val:0{fsize*2}X}  ({val})"
        else:
            try:
                ival = int(val)
                desc = f"0x{ival:0{fsize*2}X}  ({ival})"
            except Exception:
                desc = repr(val)

        lines.append(f"  +0x{off:02X} [{fsize:2}] {name:<14} {ftype.__name__:<12} = {desc}")
    lines += ["Raw:", " ".join(f"{b:02X}" for b in buf)]
    lines.append(f"Words {wordSize*8}-bit (LE):")
    trunc = (size // wordSize) * wordSize
    fmt   = "<I" if wordSize == 4 else "<Q"
    width = 8 if wordSize == 4 else 16
    try:
        words = [w for (w,) in struct.iter_unpack(fmt, buf[:trunc])]
    except Exception as e:
        print("Error: ", e)
        print(traceback.format_exc())

    perRow = 4 if wordSize == 4 else 2
    for i in range(0, len(words), perRow):
        chunk = words[i:i+perRow]
        off   = i * wordSize
        lines.append(f"  +0x{off:02X}: " + "  ".join(f"0x{w:0{width}X}" for w in chunk))
    return "\n".join(lines)

# dump bytes from a ctypes struct (no field names needed)
def dump_ctypes_struct(obj: C.Structure) -> str:
    return hexdump(C.string_at(C.addressof(obj), C.sizeof(obj)))

# Some Sample Usage
# print(dump_ctypes_struct(crSe32))
# print(dump_ctypes_struct(crSe64))


# print(bytes(crSe32).hex(' ').upper())
# print(bytes(crSe64).hex(' ').upper())

# print(dumpWords(bytes(crSe32), 4))   # same as dwords_le
# print(dumpWords(bytes(crSe64), 8))   # same as qwords_le


# print(dumpStruct(crSe32, wordSize=4))
# print(dumpStruct(crSe64, wordSize=8))



def get_PROCESS_INFORMATION(uc: Uc, address: int, em: EMU):
    if em.arch == 32:
        return PROCESS_INFORMATION.ARCH32.from_buffer_copy(uc.mem_read(address, sizeof(PROCESS_INFORMATION.ARCH32)))
    else:
        return PROCESS_INFORMATION.ARCH64.from_buffer_copy(uc.mem_read(address, sizeof(PROCESS_INFORMATION.ARCH64)))

# Struct Aliases:
# get__PROCESS_INFORMATION = get_PROCESS_INFORMATION

# Struct Pointers:
PPROCESS_INFORMATION_32BIT = POINTER_32BIT
PPROCESS_INFORMATION_64BIT = POINTER_64BIT
LPPROCESS_INFORMATION_32BIT = POINTER_32BIT
LPPROCESS_INFORMATION_64BIT = POINTER_64BIT

class PROCESS_INFORMATION:
    class ARCH32(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['HANDLE', 'HANDLE', 'DWORD', 'DWORD']
        lookUps = {}

        # Struct Members
        hProcess: HANDLE_32BIT
        hThread: HANDLE_32BIT
        dwProcessId: DWORD
        dwThreadId: DWORD

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))

        def setValues(self, hProcess: int, hThread: int, pID: int = 0, tID: int = 0):
            self.hProcess = hProcess
            self.hThread = hThread
            if pID != 0:
                self.dwProcessId = pID
            else:
                self.dwProcessId = emuSimVals.getNextPID()
            if tID != 0:
                self.dwThreadId = tID
            else:
                self.dwThreadId = emuSimVals.getNextTID()

    class ARCH64(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['HANDLE', 'HANDLE', 'DWORD', 'DWORD']
        lookUps = {}

        # Struct Members
        hProcess: HANDLE_64BIT
        hThread: HANDLE_64BIT
        dwProcessId: DWORD
        dwThreadId: DWORD

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))

        def setValues(self, hProcess: int, hThread: int, pID: int = 0, tID: int = 0):
            self.hProcess = hProcess
            self.hThread = hThread
            if pID != 0:
                self.dwProcessId = pID
            else:
                self.dwProcessId = emuSimVals.getNextPID()
            if tID != 0:
                self.dwThreadId = tID
            else:
                self.dwThreadId = emuSimVals.getNextTID()


# class PROCESSENTRY32: # Needs Redone
#     # Backs both PROCESSENTRY32 and PROCESSENTRY32W
#     types = ['DWORD','DWORD','DWORD','ULONG_PTR','DWORD','DWORD','DWORD','LONG','DWORD','CHAR'] 
#     names = ['dwSize','cntUsage','th32ProcessID','th32DefaultHeapID','th32ModuleID','cntThreads','th32ParentProcessID','pcPriClassBase','dwFlags','szExeFile']

#     def __init__(self, processID, threadCount, parent_pID, baseThreadPriority, exeFile: str):
#         self.dwSizeA = 296 # Ascii Size
#         self.dwSizeW = 556 # Unicode Size
#         self.cntUsage = 0 # No Longer Used
#         self.th32ProcessID = processID
#         self.th32DefaultHeapID = 0 # No Longer Used
#         self.th32ModuleID = 0 # No Longer Used
#         self.cntThreads= threadCount
#         self.th32ParentProcessID = parent_pID
#         self.pcPriClassBase = baseThreadPriority
#         self.dwFlags = 0 # No Longer Used
#         self.szExeFile = exeFile

#     def writeToMemoryA(self, uc: Uc, address):
#         packedStruct = pack('<IIILIIIlI260s', self.dwSizeA, self.cntUsage, self.th32ProcessID, self.th32DefaultHeapID, self.th32ModuleID, self.cntThreads, self.th32ParentProcessID, self.pcPriClassBase, self.dwFlags, self.szExeFile.encode('ascii'))
#         uc.mem_write(address, packedStruct)

#     def readFromMemoryA(self, uc: Uc, address):
#         data = uc.mem_read(address, self.dwSizeA)
#         unpackedStruct = unpack('<IIILIIIlI260s', data)
#         self.dwSizeA = unpackedStruct[0]
#         self.cntUsage = unpackedStruct[1]
#         self.th32ProcessID = unpackedStruct[2]
#         self.th32DefaultHeapID = unpackedStruct[3]
#         self.th32ModuleID = unpackedStruct[4]
#         self.cntThreads = unpackedStruct[5]
#         self.th32ParentProcessID = unpackedStruct[6]
#         self.pcPriClassBase = unpackedStruct[7]
#         self.dwFlags = unpackedStruct[8]
#         self.szExeFile = unpackedStruct[9].decode()

#     def writeToMemoryW(self, uc: Uc, address):
#         packedStruct = pack('<IIILIIIlI520s', self.dwSizeW, self.cntUsage, self.th32ProcessID, self.th32DefaultHeapID, self.th32ModuleID, self.cntThreads, self.th32ParentProcessID, self.pcPriClassBase, self.dwFlags,self.szExeFile.encode('utf-16')[2:])
#         uc.mem_write(address, packedStruct)

#     def readFromMemoryW(self, uc: Uc, address):
#         data = uc.mem_read(address, self.dwSizeW)
#         unpackedStruct = unpack('<IIILIIIlI520s', data)
#         self.dwSizeW = unpackedStruct[0]
#         self.cntUsage = unpackedStruct[1]
#         self.th32ProcessID = unpackedStruct[2]
#         self.th32DefaultHeapID = unpackedStruct[3]
#         self.th32ModuleID = unpackedStruct[4]
#         self.cntThreads = unpackedStruct[5]
#         self.th32ParentProcessID = unpackedStruct[6]
#         self.pcPriClassBase = unpackedStruct[7]
#         self.dwFlags = unpackedStruct[8]
#         self.szExeFile = unpackedStruct[9].decode()

# Needs Redone More
# Struct PROCESSENTRY32
# Alias Names: tagPROCESSENTRY32
# Alias Pointer Names: 

def get_PROCESSENTRY32(uc: Uc, address: int, em: EMU):
    if em.arch == 32:
        return PROCESSENTRY32.ARCH32.from_buffer_copy(uc.mem_read(address, sizeof(PROCESSENTRY32.ARCH32)))
    else:
        return PROCESSENTRY32.ARCH64.from_buffer_copy(uc.mem_read(address, sizeof(PROCESSENTRY32.ARCH64)))

# Struct Aliases:
# get_tagPROCESSENTRY32 = get_PROCESSENTRY32

class PROCESSENTRY32:

    class ARCH32(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['DWORD', 'DWORD', 'DWORD', 'ULONG_PTR', 'DWORD', 'DWORD', 'DWORD', 'LONG', 'DWORD', 'CHAR']
        lookUps = {}

        # Struct Members
        dwSize: DWORD
        cntUsage: DWORD
        th32ProcessID: DWORD
        th32DefaultHeapID: ULONG_PTR_32BIT
        th32ModuleID: DWORD
        cntThreads: DWORD
        th32ParentProcessID: DWORD
        pcPriClassBase: LONG
        dwFlags: DWORD
        szExeFile: CHAR * MAX_PATH

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))


    class ARCH64(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['DWORD', 'DWORD', 'DWORD', 'ULONG_PTR', 'DWORD', 'DWORD', 'DWORD', 'LONG', 'DWORD', 'CHAR']
        lookUps = {}

        # Struct Members
        dwSize: DWORD
        cntUsage: DWORD
        th32ProcessID: DWORD
        th32DefaultHeapID: ULONG_PTR_64BIT
        th32ModuleID: DWORD
        cntThreads: DWORD
        th32ParentProcessID: DWORD
        pcPriClassBase: LONG
        dwFlags: DWORD
        szExeFile: CHAR * MAX_PATH

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))

# Struct PROCESSENTRY32W
# Alias Names: tagPROCESSENTRY32W
# Alias Pointer Names: 

def get_PROCESSENTRY32W(uc: Uc, address: int, em: EMU):
    if em.arch == 32:
        return PROCESSENTRY32W.ARCH32.from_buffer_copy(uc.mem_read(address, sizeof(PROCESSENTRY32W.ARCH32)))
    else:
        return PROCESSENTRY32W.ARCH64.from_buffer_copy(uc.mem_read(address, sizeof(PROCESSENTRY32W.ARCH64)))

# Struct Aliases:
# get_tagPROCESSENTRY32W = get_PROCESSENTRY32W

class PROCESSENTRY32W:

    class ARCH32(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['DWORD', 'DWORD', 'DWORD', 'ULONG_PTR', 'DWORD', 'DWORD', 'DWORD', 'LONG', 'DWORD', 'WCHAR']
        lookUps = {}

        # Struct Members
        dwSize: DWORD
        cntUsage: DWORD
        th32ProcessID: DWORD
        th32DefaultHeapID: ULONG_PTR_32BIT
        th32ModuleID: DWORD
        cntThreads: DWORD
        th32ParentProcessID: DWORD
        pcPriClassBase: LONG
        dwFlags: DWORD
        szExeFile: WCHAR * MAX_PATH

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))

    class ARCH64(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['DWORD', 'DWORD', 'DWORD', 'ULONG_PTR', 'DWORD', 'DWORD', 'DWORD', 'LONG', 'DWORD', 'WCHAR']
        lookUps = {}

        # Struct Members
        dwSize: DWORD
        cntUsage: DWORD
        th32ProcessID: DWORD
        th32DefaultHeapID: ULONG_PTR_64BIT
        th32ModuleID: DWORD
        cntThreads: DWORD
        th32ParentProcessID: DWORD
        pcPriClassBase: LONG
        dwFlags: DWORD
        szExeFile: WCHAR * MAX_PATH

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))

class THREADENTRY32:
    types = ['DWORD','DWORD','DWORD','DWORD','LONG','LONG','DWORD']
    lookUps = {}
    names = ['dwSize','cntUsage','th32ThreadID','th32OwnerProcessID','tpBasePri','tpDeltaPri','dwFlags']
    
    def __init__(self, ThreadID, OwnerProcessID, tpBasePri):
        self.dwSize = 28
        self.cntUsage = 0
        self.th32ThreadID = ThreadID
        self.th32OwnerProcessID = OwnerProcessID
        if tpBasePri < 0 or tpBasePri > 31:
            tpBasePri = 16
        self.tpBasePri = tpBasePri
        self.tpDeltaPri = 0
        self.dwFlags = 0

    def writeToMemory(self, uc: Uc, address):
        packedStruct = pack('<IIIIllI', self.dwSize, self.cntUsage, self.th32ThreadID, self.th32OwnerProcessID, self.tpBasePri, self.tpDeltaPri, self.dwFlags)
        uc.mem_write(address, packedStruct)

    def readFromMemory(self, uc: Uc, address):
        data = uc.mem_read(address, self.dwSize)
        unpackedStruct = unpack('<IIIIllI', data)
        self.dwSize = unpackedStruct[0]
        self.cntUsage = unpackedStruct[1]
        self.th32ThreadID = unpackedStruct[2]
        self.th32OwnerProcessID = unpackedStruct[3]
        self.tpBasePri = unpackedStruct[4]
        self.tpDeltaPri = unpackedStruct[5]
        self.dwFlags = unpackedStruct[6]

class MODULEENTRY32: # Needs Redone
    # Backs both MODULEENTRY32 and MODULEENTRY32W
    types = ['DWORD','DWORD','DWORD','DWORD','DWORD','BYTE','DWORD','HMODULE','char','char']
    names = ['dwSize','th32ModuleID','th32ProcessID','GlblcntUsage','ProccntUsage','*modBaseAddr','modBaseSize','hModule','szModule','szExePath']

    def __init__(self, th32ProcessID, modBaseAddr, modBaseSize, hModule, szModule: str, szExePath: str):
        self.dwSizeA = 548 # Ascii Size
        self.dwSizeW = 1064 # unicode Size
        self.th32ModuleID = 1 # No Longer Used
        self.th32ProcessID = th32ProcessID
        self.GlblcntUsage = 0xFFFF
        self.ProccntUsage = 0xFFFF
        self.modBaseAddr = modBaseAddr
        self.modBaseSize = modBaseSize
        self.hModule = hModule
        self.szModule = szModule
        self.szExePath = szExePath

    def writeToMemoryA(self, uc: Uc, address):
        packedStruct = pack('<IIIIIIII256s260s', self.dwSizeA, self.th32ModuleID, self.th32ProcessID, self.GlblcntUsage, self.ProccntUsage, self.modBaseAddr, self.modBaseSize, self.hModule, self.szModule.encode('ascii'), self.szExePath.encode('ascii'))
        uc.mem_write(address, packedStruct)

    def readFromMemoryA(self, uc: Uc, address):
        data = uc.mem_read(address, self.dwSizeA)
        unpackedStruct = unpack('<IIIIIIII256s260s', data)
        self.dwSizeA = unpackedStruct[0]
        self.th32ModuleID = unpackedStruct[1]
        self.th32ProcessID = unpackedStruct[2]
        self.GlblcntUsage = unpackedStruct[3]
        self.ProccntUsage = unpackedStruct[4]
        self.modBaseAddr = unpackedStruct[5]
        self.modBaseSize = unpackedStruct[6]
        self.hModule = unpackedStruct[7]
        self.szModule = unpackedStruct[8].decode()
        self.szExePath = unpackedStruct[9].decode()

    def writeToMemoryW(self, uc: Uc, address):
        packedStruct = pack('<IIIIIIII512s520s', self.dwSizeW, self.th32ModuleID, self.th32ProcessID, self.GlblcntUsage, self.ProccntUsage, self.modBaseAddr, self.modBaseSize, self.hModule, self.szModule.encode('utf-16')[2:], self.szExePath.encode('utf-16')[2:])
        uc.mem_write(address, packedStruct)

    def readFromMemoryW(self, uc: Uc, address):
        data = uc.mem_read(address, self.dwSizeW)
        unpackedStruct = unpack('<IIIIIIII512s520s', data)
        self.dwSizeW = unpackedStruct[0]
        self.th32ModuleID = unpackedStruct[1]
        self.th32ProcessID = unpackedStruct[2]
        self.GlblcntUsage = unpackedStruct[3]
        self.ProccntUsage = unpackedStruct[4]
        self.modBaseAddr = unpackedStruct[5]
        self.modBaseSize = unpackedStruct[6]
        self.hModule = unpackedStruct[7]
        self.szModule = unpackedStruct[8].decode()
        self.szExePath = unpackedStruct[9].decode()

# Struct SECURITY_DESCRIPTOR
# Alias Names: _SECURITY_DESCRIPTOR
# Alias Pointer Names: PSECURITY_DESCRIPTOR
def get_SECURITY_DESCRIPTOR(uc: Uc, address: int, em: EMU):
    control = int.from_bytes(uc.mem_read(address + 2, 2), 'little')
    if control & 0x8000:
        descriptor = SECURITY_DESCRIPTOR_RELATIVE.from_buffer_copy(uc.mem_read(address, sizeof(SECURITY_DESCRIPTOR_RELATIVE)))
        descriptor.types = ['BYTE', 'BYTE', 'SECURITY_DESCRIPTOR_CONTROL', 'DWORD', 'DWORD', 'DWORD', 'DWORD']
        descriptor.lookUps = {}
        return descriptor
    if em.arch == 32:
        return SECURITY_DESCRIPTOR.ARCH32.from_buffer_copy(uc.mem_read(address, sizeof(SECURITY_DESCRIPTOR.ARCH32)))
    else:
        return SECURITY_DESCRIPTOR.ARCH64.from_buffer_copy(uc.mem_read(address, sizeof(SECURITY_DESCRIPTOR.ARCH64)))

# Struct Aliases:
# get__SECURITY_DESCRIPTOR = get_SECURITY_DESCRIPTOR

# Struct Pointers:
PSECURITY_DESCRIPTOR_32BIT = POINTER_32BIT
PSECURITY_DESCRIPTOR_64BIT = POINTER_64BIT

class SECURITY_DESCRIPTOR:

    class ARCH32(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['BYTE', 'BYTE', 'SECURITY_DESCRIPTOR_CONTROL', 'PSID', 'PSID', 'PACL', 'PACL']
        lookUps = {}

        # Struct Members
        Revision: BYTE
        Sbz1: BYTE
        Control: SECURITY_DESCRIPTOR_CONTROL
        Owner: POINTER_32BIT
        Group: POINTER_32BIT
        Sacl: POINTER_32BIT
        Dacl: POINTER_32BIT

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))

    class ARCH64(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['BYTE', 'BYTE', 'SECURITY_DESCRIPTOR_CONTROL', 'PSID', 'PSID', 'PACL', 'PACL']
        lookUps = {}

        # Struct Members
        Revision: BYTE
        Sbz1: BYTE
        Control: SECURITY_DESCRIPTOR_CONTROL
        Owner: POINTER_64BIT
        Group: POINTER_64BIT
        Sacl: POINTER_64BIT
        Dacl: POINTER_64BIT

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))

# Struct SHARE_INFO_0
# Alias Names: _SHARE_INFO_0
# Alias Pointer Names: PSHARE_INFO_0, LPSHARE_INFO_0


def get_ENUM_SERVICE_STATUS(uc: Uc, address: int, em: EMU, wide=True):
    pointer = POINTER_64BIT if em.arch == 64 else POINTER_32BIT
    structureType = type('ENUM_SERVICE_STATUS', (LittleEndianStructure,), {'_fields_': [('lpServiceName', pointer), ('lpDisplayName', pointer), ('ServiceStatus', SERVICE_STATUS)], 'types': ['LPWSTR' if wide else 'LPSTR', 'LPWSTR' if wide else 'LPSTR', 'SERVICE_STATUS'], 'lookUps': {}})
    return structureType.from_buffer_copy(uc.mem_read(address, sizeof(structureType)))

def get_SERVICE_CONFIGURATION(uc: Uc, address: int, em: EMU, wide=True, level=None):
    pointer = POINTER_64BIT if em.arch == 64 else POINTER_32BIT
    stringType = 'LPWSTR' if wide else 'LPSTR'
    lookUps = {}
    flagFields = []
    if level is None:
        fields = [('dwServiceType', DWORD), ('dwStartType', DWORD), ('dwErrorControl', DWORD), ('lpBinaryPathName', pointer), ('lpLoadOrderGroup', pointer), ('dwTagId', DWORD), ('lpDependencies', pointer), ('lpServiceStartName', pointer), ('lpDisplayName', pointer)]
        types = ['DWORD', 'DWORD', 'DWORD', stringType, stringType, 'DWORD', 'MULTI_SZ', stringType, stringType]
        lookUps = {0: ReverseLookUps.Service.TYPE, 1: {0: 'SERVICE_BOOT_START', 1: 'SERVICE_SYSTEM_START', 2: 'SERVICE_AUTO_START', 3: 'SERVICE_DEMAND_START', 4: 'SERVICE_DISABLED'}, 2: {0: 'SERVICE_ERROR_IGNORE', 1: 'SERVICE_ERROR_NORMAL', 2: 'SERVICE_ERROR_SEVERE', 3: 'SERVICE_ERROR_CRITICAL'}}
        flagFields = [0]
    elif level == 1:
        fields, types = [('lpDescription', pointer)], [stringType]
    elif level == 2:
        fields = [('dwResetPeriod', DWORD), ('lpRebootMsg', pointer), ('lpCommand', pointer), ('cActions', DWORD), ('lpsaActions', pointer)]
        types = ['DWORD', stringType, stringType, 'DWORD', 'SC_ACTION *']
    elif level == 3:
        fields, types = [('fDelayedAutostart', DWORD)], ['BOOL']
        lookUps = {0: {0: 'FALSE', 1: 'TRUE'}}
    elif level == 4:
        fields, types = [('fFailureActionsOnNonCrashFailures', DWORD)], ['BOOL']
        lookUps = {0: {0: 'FALSE', 1: 'TRUE'}}
    elif level == 5:
        fields, types = [('dwServiceSidType', DWORD)], ['DWORD']
        lookUps = {0: {0: 'SERVICE_SID_TYPE_NONE', 1: 'SERVICE_SID_TYPE_UNRESTRICTED', 3: 'SERVICE_SID_TYPE_RESTRICTED'}}
    elif level == 6:
        fields, types = [('pmszRequiredPrivileges', pointer)], ['MULTI_SZ']
    elif level == 7:
        fields, types = [('dwPreshutdownTimeout', DWORD)], ['DWORD']
    elif level == 8:
        fields, types = [('cTriggers', DWORD), ('pTriggers', pointer), ('pReserved', pointer)], ['DWORD', 'SERVICE_TRIGGER *', 'BYTE *']
    elif level == 9:
        fields, types = [('usPreferredNode', WORD), ('fDelete', BYTE)], ['USHORT', 'BOOLEAN']
        lookUps = {1: {0: 'FALSE', 1: 'TRUE'}}
    elif level == 12:
        fields, types = [('dwLaunchProtected', DWORD)], ['DWORD']
        lookUps = {0: {0: 'SERVICE_LAUNCH_PROTECTED_NONE', 1: 'SERVICE_LAUNCH_PROTECTED_WINDOWS', 2: 'SERVICE_LAUNCH_PROTECTED_WINDOWS_LIGHT', 3: 'SERVICE_LAUNCH_PROTECTED_ANTIMALWARE_LIGHT'}}
    else:
        raise ValueError('unsupported service configuration layout')
    structureType = type('SERVICE_CONFIGURATION', (LittleEndianStructure,), {'_fields_': fields, 'types': types, 'lookUps': lookUps, 'flagFields': flagFields})
    return structureType.from_buffer_copy(uc.mem_read(address, sizeof(structureType)))

def get_SERVICE_CONTROL_STATUS_REASON_PARAMS(uc: Uc, address: int, em: EMU, wide=True):
    pointer = POINTER_64BIT if em.arch == 64 else POINTER_32BIT
    fields = [('dwReason', DWORD), ('pszComment', pointer), ('ServiceStatus', SERVICE_STATUS_PROCESS)]
    structureType = type('SERVICE_CONTROL_STATUS_REASON_PARAMS', (LittleEndianStructure,), {'_fields_': fields, 'types': ['DWORD', 'LPWSTR' if wide else 'LPSTR', 'SERVICE_STATUS_PROCESS'], 'lookUps': {}})
    return structureType.from_buffer_copy(uc.mem_read(address, sizeof(structureType)))

def get_SERVICE_NOTIFY(uc: Uc, address: int, em: EMU, wide=True):
    pointer = POINTER_64BIT if em.arch == 64 else POINTER_32BIT
    fields = [('dwVersion', DWORD), ('pfnNotifyCallback', pointer), ('pContext', pointer), ('dwNotificationStatus', DWORD), ('ServiceStatus', SERVICE_STATUS_PROCESS), ('dwNotificationTriggered', DWORD), ('pszServiceNames', pointer)]
    structureType = type('SERVICE_NOTIFY', (LittleEndianStructure,), {'_fields_': fields, 'types': ['DWORD', 'SC_NOTIFY_CALLBACK', 'LPVOID', 'DWORD', 'SERVICE_STATUS_PROCESS', 'DWORD', 'MULTI_SZ'], 'lookUps': {0: {2: 'SERVICE_NOTIFY_STATUS_CHANGE'}, 3: ReverseLookUps.ErrorCodes}})
    return structureType.from_buffer_copy(uc.mem_read(address, sizeof(structureType)))

def get_SERVICE_TABLE_ENTRY(uc: Uc, address: int, em: EMU, wide=True):
    pointer = POINTER_64BIT if em.arch == 64 else POINTER_32BIT
    structureType = type('SERVICE_TABLE_ENTRY', (LittleEndianStructure,), {'_fields_': [('lpServiceName', pointer), ('lpServiceProc', pointer)], 'types': ['LPWSTR' if wide else 'LPSTR', 'SERVICE_MAIN_FUNCTION'], 'lookUps': {}})
    return structureType.from_buffer_copy(uc.mem_read(address, sizeof(structureType)))


class KEY_FLAGS_INFORMATION(LittleEndianStructure):
    types = ['ULONG']
    lookUps = {}
    _fields_ = [('UserFlags', ULONG)]


class KEY_HANDLE_TAGS_INFORMATION(LittleEndianStructure):
    types = ['ULONG']
    lookUps = {}
    _fields_ = [('HandleTags', ULONG)]


class KEY_VALUE_PARTIAL_INFORMATION_ALIGN64(LittleEndianStructure):
    types = ['ULONG', 'ULONG', 'UCHAR']
    lookUps = {}
    _fields_ = [('Type', ULONG), ('DataLength', ULONG), ('Data', UCHAR * 1)]


class SC_ACTION(LittleEndianStructure):
    types = ['SC_ACTION_TYPE', 'DWORD']
    lookUps = {0: {0: 'SC_ACTION_NONE', 1: 'SC_ACTION_RESTART', 2: 'SC_ACTION_REBOOT', 3: 'SC_ACTION_RUN_COMMAND'}}
    _fields_ = [('Type', DWORD), ('Delay', DWORD)]


class SERVICE_STATUS(LittleEndianStructure):
    types = ['DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD']
    lookUps = {0: ReverseLookUps.Service.TYPE, 1: ReverseLookUps.Service.STATE, 2: ReverseLookUps.Service.ACCEPTED_CONTROLS, 3: ReverseLookUps.ErrorCodes}
    _fields_ = [('dwServiceType', DWORD), ('dwCurrentState', DWORD), ('dwControlsAccepted', DWORD), ('dwWin32ExitCode', DWORD), ('dwServiceSpecificExitCode', DWORD), ('dwCheckPoint', DWORD), ('dwWaitHint', DWORD)]


def get_SHARE_INFO_0(uc: Uc, address: int, em: EMU):
    return SHARE_INFO_0.from_buffer_copy(uc.mem_read(address, sizeof(SHARE_INFO_0)))

# Struct Aliases:
# get__SHARE_INFO_0 = get_SHARE_INFO_0

# Struct Pointers:
PSHARE_INFO_0_32BIT = POINTER_32BIT
PSHARE_INFO_0_64BIT = POINTER_64BIT
LPSHARE_INFO_0_32BIT = POINTER_32BIT
LPSHARE_INFO_0_64BIT = POINTER_64BIT

class SHARE_INFO_0(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
    types = ['LMSTR']
    lookUps = {}

    # Struct Members
    shi0_netname: LMSTR

    def writeToMemory(self, uc: Uc, address: int):
        uc.mem_write(address, bytes(self))


# Struct SHARE_INFO_1
# Alias Names: _SHARE_INFO_1
# Alias Pointer Names: PSHARE_INFO_1, LPSHARE_INFO_1

def get_SHARE_INFO_1(uc: Uc, address: int, em: EMU):
    return SHARE_INFO_1.from_buffer_copy(uc.mem_read(address, sizeof(SHARE_INFO_1)))

# Struct Aliases:
# get__SHARE_INFO_1 = get_SHARE_INFO_1

# Struct Pointers:
PSHARE_INFO_1_32BIT = POINTER_32BIT
PSHARE_INFO_1_64BIT = POINTER_64BIT
LPSHARE_INFO_1_32BIT = POINTER_32BIT
LPSHARE_INFO_1_64BIT = POINTER_64BIT

class SHARE_INFO_1(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
    types = ['LMSTR', 'DWORD', 'LMSTR']
    lookUps = {}

    # Struct Members
    shi1_netname: LMSTR
    shi1_type: DWORD
    shi1_remark: LMSTR

    def writeToMemory(self, uc: Uc, address: int):
        uc.mem_write(address, bytes(self))


# Struct SHARE_INFO_2
# Alias Names: _SHARE_INFO_2
# Alias Pointer Names: PSHARE_INFO_2, LPSHARE_INFO_2

def get_SHARE_INFO_2(uc: Uc, address: int, em: EMU):
    return SHARE_INFO_2.from_buffer_copy(uc.mem_read(address, sizeof(SHARE_INFO_2)))

# Struct Aliases:
# get__SHARE_INFO_2 = get_SHARE_INFO_2

# Struct Pointers:
PSHARE_INFO_2_32BIT = POINTER_32BIT
PSHARE_INFO_2_64BIT = POINTER_64BIT
LPSHARE_INFO_2_32BIT = POINTER_32BIT
LPSHARE_INFO_2_64BIT = POINTER_64BIT

class SHARE_INFO_2(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
    types = ['LMSTR', 'DWORD', 'LMSTR', 'DWORD', 'DWORD', 'DWORD', 'LMSTR', 'LMSTR']
    lookUps = {}

    # Struct Members
    shi2_netname: LMSTR
    shi2_type: DWORD
    shi2_remark: LMSTR
    shi2_permissions: DWORD
    shi2_max_uses: DWORD
    shi2_current_uses: DWORD
    shi2_path: LMSTR
    shi2_passwd: LMSTR

    def writeToMemory(self, uc: Uc, address: int):
        uc.mem_write(address, bytes(self))


# Struct SHARE_INFO_501
# Alias Names: _SHARE_INFO_501
# Alias Pointer Names: PSHARE_INFO_501, LPSHARE_INFO_501

def get_SHARE_INFO_501(uc: Uc, address: int, em: EMU):
    return SHARE_INFO_501.from_buffer_copy(uc.mem_read(address, sizeof(SHARE_INFO_501)))

# Struct Aliases:
# get__SHARE_INFO_501 = get_SHARE_INFO_501

# Struct Pointers:
PSHARE_INFO_501_32BIT = POINTER_32BIT
PSHARE_INFO_501_64BIT = POINTER_64BIT
LPSHARE_INFO_501_32BIT = POINTER_32BIT
LPSHARE_INFO_501_64BIT = POINTER_64BIT

class SHARE_INFO_501(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
    types = ['LMSTR', 'DWORD', 'LMSTR', 'DWORD']
    lookUps = {}

    # Struct Members
    shi501_netname: LMSTR
    shi501_type: DWORD
    shi501_remark: LMSTR
    shi501_flags: DWORD

    def writeToMemory(self, uc: Uc, address: int):
        uc.mem_write(address, bytes(self))

# Struct SHARE_INFO_502
# Alias Names: _SHARE_INFO_502
# Alias Pointer Names: PSHARE_INFO_502, LPSHARE_INFO_502

def get_SHARE_INFO_502(uc: Uc, address: int, em: EMU):
    if em.arch == 32:
        return SHARE_INFO_502.ARCH32.from_buffer_copy(uc.mem_read(address, sizeof(SHARE_INFO_502.ARCH32)))
    else:
        return SHARE_INFO_502.ARCH64.from_buffer_copy(uc.mem_read(address, sizeof(SHARE_INFO_502.ARCH64)))

# Struct Aliases:
# get__SHARE_INFO_502 = get_SHARE_INFO_502

# Struct Pointers:
PSHARE_INFO_502_32BIT = POINTER_32BIT
PSHARE_INFO_502_64BIT = POINTER_64BIT
LPSHARE_INFO_502_32BIT = POINTER_32BIT
LPSHARE_INFO_502_64BIT = POINTER_64BIT

class SHARE_INFO_502:

    class ARCH32(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['LMSTR', 'DWORD', 'LMSTR', 'DWORD', 'DWORD', 'DWORD', 'LMSTR', 'LMSTR', 'DWORD', 'PSECURITY_DESCRIPTOR']
        lookUps = {}

        # Struct Members
        shi502_netname: LMSTR
        shi502_type: DWORD
        shi502_remark: LMSTR
        shi502_permissions: DWORD
        shi502_max_uses: DWORD
        shi502_current_uses: DWORD
        shi502_path: LMSTR
        shi502_passwd: LMSTR
        shi502_reserved: DWORD
        shi502_security_descriptor: PSECURITY_DESCRIPTOR_32BIT

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))

    class ARCH64(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['LMSTR', 'DWORD', 'LMSTR', 'DWORD', 'DWORD', 'DWORD', 'LMSTR', 'LMSTR', 'DWORD', 'PSECURITY_DESCRIPTOR']
        lookUps = {}

        # Struct Members
        shi502_netname: LMSTR
        shi502_type: DWORD
        shi502_remark: LMSTR
        shi502_permissions: DWORD
        shi502_max_uses: DWORD
        shi502_current_uses: DWORD
        shi502_path: LMSTR
        shi502_passwd: LMSTR
        shi502_reserved: DWORD
        shi502_security_descriptor: PSECURITY_DESCRIPTOR_64BIT

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))


# Struct SHARE_INFO_503
# Alias Names: _SHARE_INFO_503
# Alias Pointer Names: PSHARE_INFO_503, LPSHARE_INFO_503

def get_SHARE_INFO_503(uc: Uc, address: int, em: EMU):
    if em.arch == 32:
        return SHARE_INFO_503.ARCH32.from_buffer_copy(uc.mem_read(address, sizeof(SHARE_INFO_503.ARCH32)))
    else:
        return SHARE_INFO_503.ARCH64.from_buffer_copy(uc.mem_read(address, sizeof(SHARE_INFO_503.ARCH64)))

# Struct Aliases:
# get__SHARE_INFO_503 = get_SHARE_INFO_503

# Struct Pointers:
PSHARE_INFO_503_32BIT = POINTER_32BIT
PSHARE_INFO_503_64BIT = POINTER_64BIT
LPSHARE_INFO_503_32BIT = POINTER_32BIT
LPSHARE_INFO_503_64BIT = POINTER_64BIT

class SHARE_INFO_503:

    class ARCH32(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['LMSTR', 'DWORD', 'LMSTR', 'DWORD', 'DWORD', 'DWORD', 'LMSTR', 'LMSTR', 'LMSTR', 'DWORD', 'PSECURITY_DESCRIPTOR']
        
        rw1 = {0: 'STYPE_DISKTREE',  1: 'STYPE_PRINTQ', 2: 'STYPE_DEVICE', 3: 'STYPE_IPC', 2147483648: 'STYPE_SPECIAL', 1073741824: 'STYPE_TEMPORARY'}
        rw2 = {1: 'ACCESS_READ', 2: 'ACCESS_WRITE', 4: 'ACCESS_CREATE', 8: 'ACCESS_EXEC', 16: 'ACCESS_DELETE', 32: 'ACCESS_ATRIB', 64: 'ACCESS_PERM', 32768: 'ACCESS_ALL'}
        lookUps = {1: rw1, 3: rw2}


        # Struct Members
        shi503_netname: LMSTR
        shi503_type: DWORD
        shi503_remark: LMSTR
        shi503_permissions: DWORD
        shi503_max_uses: DWORD
        shi503_current_uses: DWORD
        shi503_path: LMSTR
        shi503_passwd: LMSTR
        shi503_servername: LMSTR
        shi503_reserved: DWORD
        shi503_security_descriptor: PSECURITY_DESCRIPTOR_32BIT

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))

    class ARCH64(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['LMSTR', 'DWORD', 'LMSTR', 'DWORD', 'DWORD', 'DWORD', 'LMSTR', 'LMSTR', 'LMSTR', 'DWORD', 'PSECURITY_DESCRIPTOR']

        rw1 = {0: 'STYPE_DISKTREE',  1: 'STYPE_PRINTQ', 2: 'STYPE_DEVICE', 3: 'STYPE_IPC', 2147483648: 'STYPE_SPECIAL', 1073741824: 'STYPE_TEMPORARY'}
        rw2 = {1: 'ACCESS_READ', 2: 'ACCESS_WRITE', 4: 'ACCESS_CREATE', 8: 'ACCESS_EXEC', 16: 'ACCESS_DELETE', 32: 'ACCESS_ATRIB', 64: 'ACCESS_PERM', 32768: 'ACCESS_ALL'}
        lookUps = {1: rw1, 3: rw2}


        # Struct Members
        shi503_netname: LMSTR
        shi503_type: DWORD
        shi503_remark: LMSTR
        shi503_permissions: DWORD
        shi503_max_uses: DWORD
        shi503_current_uses: DWORD
        shi503_path: LMSTR
        shi503_passwd: LMSTR
        shi503_servername: LMSTR
        shi503_reserved: DWORD
        shi503_security_descriptor: PSECURITY_DESCRIPTOR_64BIT

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))


# Struct SHARE_INFO_1005
# Alias Names: _SHARE_INFO_1005
# Alias Pointer Names: PSHARE_INFO_1005, LPSHARE_INFO_1005

def get_SHARE_INFO_1005(uc: Uc, address: int, em: EMU):
    return SHARE_INFO_1005.from_buffer_copy(uc.mem_read(address, sizeof(SHARE_INFO_1005)))

# Struct Aliases:
# get__SHARE_INFO_1005 = get_SHARE_INFO_1005

# Struct Pointers:
PSHARE_INFO_1005_32BIT = POINTER_32BIT
PSHARE_INFO_1005_64BIT = POINTER_64BIT
LPSHARE_INFO_1005_32BIT = POINTER_32BIT
LPSHARE_INFO_1005_64BIT = POINTER_64BIT

class SHARE_INFO_1005(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
    types = ['DWORD']
    rw = {1: 'SHI1005_FLAGS_DFS', 2: 'SHI1005_FLAGS_DFS_ROOT', 256: 'SHI1005_FLAGS_RESTRICT_EXCLUSIVE_OPENS', 512: 'SHI1005_FLAGS_FORCE_SHARED_DELETE', 1024: 'SHI1005_FLAGS_ALLOW_NAMESPACE_CACHING', 2048: 'SHI1005_FLAGS_ACCESS_BASED_DIRECTORY_ENUM', 4096: 'SHI1005_FLAGS_FORCE_LEVELII_OPLOCK', 8192:'SHI1005_FLAGS_ENABLE_HASH', 48: 'CSC_MASK', 8240: 'CSC_MASK_EXT'}
    lookUps = {0: rw}

    # Struct Members
    shi1005_flags: DWORD

    def writeToMemory(self, uc: Uc, address: int):
        uc.mem_write(address, bytes(self))

# Struct STARTUPINFOA
# Alias Names: _STARTUPINFOA
# Alias Pointer Names: LPSTARTUPINFOA

def get_STARTUPINFOA(uc: Uc, address: int, em: EMU):
    if em.arch == 32:
        return STARTUPINFOA.ARCH32.from_buffer_copy(uc.mem_read(address, sizeof(STARTUPINFOA.ARCH32)))
    else:
        return STARTUPINFOA.ARCH64.from_buffer_copy(uc.mem_read(address, sizeof(STARTUPINFOA.ARCH64)))

# Struct Aliases:
# get__STARTUPINFOA = get_STARTUPINFOA

# Struct Pointers:
LPSTARTUPINFOA_32BIT = POINTER_32BIT
LPSTARTUPINFOA_64BIT = POINTER_64BIT

class STARTUPINFOA:

    class ARCH32(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['DWORD', 'LPSTR', 'LPSTR', 'LPSTR', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'WORD', 'WORD', 'LPBYTE', 'HANDLE', 'HANDLE', 'HANDLE']
        lookUps = {}

        # Struct Members
        cb: DWORD
        lpReserved: LPSTR_32BIT
        lpDesktop: LPSTR_32BIT
        lpTitle: LPSTR_32BIT
        dwX: DWORD
        dwY: DWORD
        dwXSize: DWORD
        dwYSize: DWORD
        dwXCountChars: DWORD
        dwYCountChars: DWORD
        dwFillAttribute: DWORD
        dwFlags: DWORD
        wShowWindow: WORD
        cbReserved2: WORD
        lpReserved2: LPBYTE_32BIT
        hStdInput: HANDLE_32BIT
        hStdOutput: HANDLE_32BIT
        hStdError: HANDLE_32BIT

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))

    class ARCH64(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['DWORD', 'LPSTR', 'LPSTR', 'LPSTR', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'WORD', 'WORD', 'LPBYTE', 'HANDLE', 'HANDLE', 'HANDLE']
        lookUps = {}

        # Struct Members
        cb: DWORD
        lpReserved: LPSTR_64BIT
        lpDesktop: LPSTR_64BIT
        lpTitle: LPSTR_64BIT
        dwX: DWORD
        dwY: DWORD
        dwXSize: DWORD
        dwYSize: DWORD
        dwXCountChars: DWORD
        dwYCountChars: DWORD
        dwFillAttribute: DWORD
        dwFlags: DWORD
        wShowWindow: WORD
        cbReserved2: WORD
        lpReserved2: LPBYTE_64BIT
        hStdInput: HANDLE_64BIT
        hStdOutput: HANDLE_64BIT
        hStdError: HANDLE_64BIT

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))

# Struct STARTUPINFOEXA
# Alias Names: _STARTUPINFOEXA
# Alias Pointer Names: LPSTARTUPINFOEXA

def get_STARTUPINFOEXA(uc: Uc, address: int, em: EMU):
    if em.arch == 32:
        return STARTUPINFOEXA.ARCH32.from_buffer_copy(uc.mem_read(address, sizeof(STARTUPINFOEXA.ARCH32)))
    else:
        return STARTUPINFOEXA.ARCH64.from_buffer_copy(uc.mem_read(address, sizeof(STARTUPINFOEXA.ARCH64)))

# Struct Aliases:
# get__STARTUPINFOEXA = get_STARTUPINFOEXA

# Struct Pointers:
LPSTARTUPINFOEXA_32BIT = POINTER_32BIT
LPSTARTUPINFOEXA_64BIT = POINTER_64BIT

class STARTUPINFOEXA:

    class ARCH32(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['STARTUPINFOA', 'LPPROC_THREAD_ATTRIBUTE_LIST']
        lookUps = {}

        # Struct Members
        StartupInfo: STARTUPINFOA.ARCH32
        lpAttributeList: LPPROC_THREAD_ATTRIBUTE_LIST_32BIT

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))

    class ARCH64(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['STARTUPINFOA', 'LPPROC_THREAD_ATTRIBUTE_LIST']
        lookUps = {}

        # Struct Members
        StartupInfo: STARTUPINFOA.ARCH64
        lpAttributeList: LPPROC_THREAD_ATTRIBUTE_LIST_64BIT

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))


# Struct RECTL
# Alias Names: _RECTL
# Alias Pointer Names: PRECTL

def get_RECTL(uc: Uc, address: int, em: EMU):
    return RECTL.from_buffer_copy(uc.mem_read(address, sizeof(RECTL)))

# Struct Aliases:
# get__RECTL = get_RECTL

# Struct Pointers:
PRECTL_32BIT = POINTER_32BIT
PRECTL_64BIT = POINTER_64BIT

class RECTL(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
    types = ['LONG', 'LONG', 'LONG', 'LONG']
    lookUps = {}

    # Struct Members
    left: LONG
    top: LONG
    right: LONG
    bottom: LONG

    def writeToMemory(self, uc: Uc, address: int):
        uc.mem_write(address, bytes(self))


# Struct MODULEINFO
# Alias Names: _MODULEINFO
# Alias Pointer Names: LPMODULEINFO

def get_MODULEINFO(uc: Uc, address: int, em: EMU):
    if em.arch == 32:
        return MODULEINFO.ARCH32.from_buffer_copy(uc.mem_read(address, sizeof(MODULEINFO.ARCH32)))
    else:
        return MODULEINFO.ARCH64.from_buffer_copy(uc.mem_read(address, sizeof(MODULEINFO.ARCH64)))

# Struct Aliases:
# get__MODULEINFO = get_MODULEINFO

# Struct Pointers:
LPMODULEINFO_32BIT = POINTER_32BIT
LPMODULEINFO_64BIT = POINTER_64BIT

class MODULEINFO:

    class ARCH32(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['LPVOID', 'DWORD', 'LPVOID']
        lookUps = {}

        # Struct Members
        lpBaseOfDll: LPVOID_32BIT
        SizeOfImage: DWORD
        EntryPoint: LPVOID_32BIT

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))

    class ARCH64(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['LPVOID', 'DWORD', 'LPVOID']
        lookUps = {}

        # Struct Members
        lpBaseOfDll: LPVOID_64BIT
        SizeOfImage: DWORD
        EntryPoint: LPVOID_64BIT

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))


# Struct tagMENUINFO
# Alias Names: MENUINFO
# Alias Pointer Names: LPMENUINFO

def get_tagMENUINFO(uc: Uc, address: int, em: EMU):
    if em.arch == 32:
        return tagMENUINFO.ARCH32.from_buffer_copy(uc.mem_read(address, sizeof(tagMENUINFO.ARCH32)))
    else:
        return tagMENUINFO.ARCH64.from_buffer_copy(uc.mem_read(address, sizeof(tagMENUINFO.ARCH64)))

# Struct Aliases:
# get_MENUINFO = get_tagMENUINFO

# Struct Pointers:
LPMENUINFO_32BIT = POINTER_32BIT
LPMENUINFO_64BIT = POINTER_64BIT

class tagMENUINFO:

    class ARCH32(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['DWORD', 'DWORD', 'DWORD', 'UINT', 'HBRUSH', 'DWORD', 'ULONG_PTR']
        rv1 = {2147483648: 'MIM_APPLYTOSUBMENUS', 2: 'MIM_BACKGROUND', 4: 'MIM_HELPID', 1: 'MIM_MAXHEIGHT', 8: 'MIM_MENUDATA', 16: 'MIM_STYLE', }
        rv2 = {2147483648: 'MNS_NOCHECK', 268435456: 'MNS_AUTODISMISS', 67108864: 'MNS_CHECKORBMP', 536870912: 'MNS_DRAGDROP', 1073741824: 'MNS_MODELESS', 134217728: 'MNS_NOTIFYBYPOS'}
        lookUps = {1: rv1, 2: rv2}

        # Struct Members
        cbSize: DWORD
        fMask: DWORD
        dwStyle: DWORD
        cyMax: UINT
        hbrBack: HBRUSH_32BIT
        dwContextHelpID: DWORD
        dwMenuData: ULONG_PTR_32BIT

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))

    class ARCH64(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['DWORD', 'DWORD', 'DWORD', 'UINT', 'HBRUSH', 'DWORD', 'ULONG_PTR']
        rv1 = {2147483648: 'MIM_APPLYTOSUBMENUS', 2: 'MIM_BACKGROUND', 4: 'MIM_HELPID', 1: 'MIM_MAXHEIGHT', 8: 'MIM_MENUDATA', 16: 'MIM_STYLE', }
        rv2 = {2147483648: 'MNS_NOCHECK', 268435456: 'MNS_AUTODISMISS', 67108864: 'MNS_CHECKORBMP', 536870912: 'MNS_DRAGDROP', 1073741824: 'MNS_MODELESS', 134217728: 'MNS_NOTIFYBYPOS'}
        lookUps = {1: rv1, 2: rv2}

        # Struct Members
        cbSize: DWORD
        fMask: DWORD
        dwStyle: DWORD
        cyMax: UINT
        hbrBack: HBRUSH_64BIT
        dwContextHelpID: DWORD
        dwMenuData: ULONG_PTR_64BIT

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))


# Struct tagDRAWTEXTPARAMS
# Alias Names: DRAWTEXTPARAMS
# Alias Pointer Names: LPDRAWTEXTPARAMS

def get_tagDRAWTEXTPARAMS(uc: Uc, address: int, em: EMU):
    return tagDRAWTEXTPARAMS.from_buffer_copy(uc.mem_read(address, sizeof(tagDRAWTEXTPARAMS)))

# Struct Aliases:
# get_DRAWTEXTPARAMS = get_tagDRAWTEXTPARAMS

# Struct Pointers:
LPDRAWTEXTPARAMS_32BIT = POINTER_32BIT
LPDRAWTEXTPARAMS_64BIT = POINTER_64BIT

class tagDRAWTEXTPARAMS(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
    types = ['UINT', 'int', 'int', 'int', 'UINT']
    lookUps = {}

    # Struct Members
    cbSize: UINT
    iTabLength: INT
    iLeftMargin: INT
    iRightMargin: INT
    uiLengthDrawn: UINT

    def writeToMemory(self, uc: Uc, address: int):
        uc.mem_write(address, bytes(self))


# Struct IMAGE_DATA_DIRECTORY
# Alias Names: _IMAGE_DATA_DIRECTORY
# Alias Pointer Names: PIMAGE_DATA_DIRECTORY

def get_IMAGE_DATA_DIRECTORY(uc: Uc, address: int, em: EMU):
    return IMAGE_DATA_DIRECTORY.from_buffer_copy(uc.mem_read(address, sizeof(IMAGE_DATA_DIRECTORY)))

# Struct Aliases:
# get__IMAGE_DATA_DIRECTORY = get_IMAGE_DATA_DIRECTORY

# Struct Pointers:
PIMAGE_DATA_DIRECTORY_32BIT = POINTER_32BIT
PIMAGE_DATA_DIRECTORY_64BIT = POINTER_64BIT

class IMAGE_DATA_DIRECTORY(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
    types = ['DWORD', 'DWORD']
    lookUps = {}

    # Struct Members
    VirtualAddress: DWORD
    Size: DWORD

    def writeToMemory(self, uc: Uc, address: int):
        uc.mem_write(address, bytes(self))


# Struct SYSTEMTIME
# Alias Names: _SYSTEMTIME
# Alias Pointer Names: *PSYSTEMTIME, *LPSYSTEMTIME

def get_SYSTEMTIME(uc: Uc, address: int, em: EMU):
    return SYSTEMTIME.from_buffer_copy(uc.mem_read(address, sizeof(SYSTEMTIME)))

# Struct Aliases:
# get__SYSTEMTIME = get_SYSTEMTIME

# Struct Pointers:
PSYSTEMTIME_32BIT = POINTER_32BIT
PSYSTEMTIME_64BIT = POINTER_64BIT
LPSYSTEMTIME_32BIT = POINTER_32BIT
LPSYSTEMTIME_64BIT = POINTER_64BIT

class SYSTEMTIME(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
    types = ['WORD', 'WORD', 'WORD', 'WORD', 'WORD', 'WORD', 'WORD', 'WORD']
    lookUps = {}

    # Struct Members
    wYear: WORD
    wMonth: WORD
    wDayOfWeek: WORD
    wDay: WORD
    wHour: WORD
    wMinute: WORD
    wSecond: WORD
    wMilliseconds: WORD

    def writeToMemory(self, uc: Uc, address: int):
        uc.mem_write(address, bytes(self))

    def setTime(self, utc: bool, customTime= 0):
        if utc:
            if customTime == 0:
                timeVal = gmtime()
            else:
                timeVal = gmtime(customTime)
        else:
            if customTime == 0:
                timeVal = localtime()
            else:
                timeVal = localtime(customTime)

        self.wYear = timeVal.tm_year
        self.wMonth = timeVal.tm_mon
        dayOfWeek = timeVal.tm_wday + 1 # Convert Monday 0 to Sunday 0
        if dayOfWeek == 7: dayOfWeek = 0
        self.wDayOfWeek = dayOfWeek
        self.wDay = timeVal.tm_mday
        self.wHour = timeVal.tm_hour
        self.wMinute = timeVal.tm_min
        self.wSecond = timeVal.tm_sec
        self.wMilliseconds = 0
    

# Struct SYSTEM_INFO
# Alias Names: _SYSTEM_INFO
# Alias Pointer Names: *LPSYSTEM_INFO

def get_SYSTEM_INFO(uc: Uc, address: int, em: EMU):
    if em.arch == 32:
        return SYSTEM_INFO.ARCH32.from_buffer_copy(uc.mem_read(address, sizeof(SYSTEM_INFO.ARCH32)))
    else:
        return SYSTEM_INFO.ARCH64.from_buffer_copy(uc.mem_read(address, sizeof(SYSTEM_INFO.ARCH64)))

# Struct Aliases:
# get__SYSTEM_INFO = get_SYSTEM_INFO

# Struct Pointers:
LPSYSTEM_INFO_32BIT = POINTER_32BIT
LPSYSTEM_INFO_64BIT = POINTER_64BIT

class SYSTEM_INFO_Helpers:
    class DummyStruct(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['WORD', 'WORD']
        lookUps = {0: ReverseLookUps.Processor}
        
        # Struct Members
        wProcessorArchitecture: WORD
        wReserved: WORD

class SYSTEM_INFO:

    class ARCH32(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['struct','DWORD','LPVOID','LPVOID','DWORD_PTR','DWORD','DWORD','DWORD','WORD','WORD']
        lookUps = {6: ReverseLookUps.ProcessorType}

        # Struct Members
        DUMMYSTRUCTNAME: SYSTEM_INFO_Helpers.DummyStruct
        dwPageSize: DWORD
        lpMinimumApplicationAddress: LPVOID_32BIT
        lpMaximumApplicationAddress: LPVOID_32BIT
        dwActiveProcessorMask: DWORD_PTR_32BIT
        dwNumberOfProcessors: DWORD
        dwProcessorType: DWORD
        dwAllocationGranularity: DWORD
        wProcessorLevel: WORD
        wProcessorRevision: WORD

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))

    class ARCH64(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['struct','DWORD','LPVOID','LPVOID','DWORD_PTR','DWORD','DWORD','DWORD','WORD','WORD']
        lookUps = {6: ReverseLookUps.ProcessorType}

        # Struct Members
        DUMMYSTRUCTNAME: SYSTEM_INFO_Helpers.DummyStruct
        dwPageSize: DWORD
        lpMinimumApplicationAddress: LPVOID_64BIT
        lpMaximumApplicationAddress: LPVOID_64BIT
        dwActiveProcessorMask: DWORD_PTR_64BIT
        dwNumberOfProcessors: DWORD
        dwProcessorType: DWORD
        dwAllocationGranularity: DWORD
        wProcessorLevel: WORD
        wProcessorRevision: WORD

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))
            
    @staticmethod
    def simulated(em, native=False):
        from .sim_values import emuSimVals
        sysinfo = SYSTEM_INFO.ARCH32() if em.arch == 32 else SYSTEM_INFO.ARCH64()
        processors = max(1, min(em.arch, int(emuSimVals.logicalProcessorCount)))
        sysinfo.DUMMYSTRUCTNAME.wProcessorArchitecture = 9 if native or em.arch == 64 else 0
        sysinfo.DUMMYSTRUCTNAME.wReserved = 0
        sysinfo.dwPageSize = 0x1000
        sysinfo.lpMinimumApplicationAddress = 0x10000
        sysinfo.lpMaximumApplicationAddress = 0xFFFEFFFF if em.arch == 32 else 0x7FFFFFFFFFFF
        sysinfo.dwActiveProcessorMask = (1 << processors) - 1
        sysinfo.dwNumberOfProcessors = processors
        sysinfo.dwProcessorType = 8664 if native or em.arch == 64 else 586
        sysinfo.dwAllocationGranularity = 0x10000
        sysinfo.wProcessorLevel = 6
        sysinfo.wProcessorRevision = 0
        return sysinfo


# Struct LIST_ENTRY
# Alias Names: _LIST_ENTRY
# Alias Pointer Names: *PLIST_ENTRY, PRLIST_ENTRY

def get_LIST_ENTRY(uc: Uc, address: int, em: EMU):
    if em.arch == 32:
        return LIST_ENTRY.ARCH32.from_buffer_copy(uc.mem_read(address, sizeof(LIST_ENTRY.ARCH32)))
    else:
        return LIST_ENTRY.ARCH64.from_buffer_copy(uc.mem_read(address, sizeof(LIST_ENTRY.ARCH64)))

# Struct Aliases:
# get__LIST_ENTRY = get_LIST_ENTRY

# Struct Pointers:
PLIST_ENTRY_32BIT = POINTER_32BIT
PLIST_ENTRY_64BIT = POINTER_64BIT
PRLIST_ENTRY_32BIT = POINTER_32BIT
PRLIST_ENTRY_64BIT = POINTER_64BIT

class LIST_ENTRY:

    class ARCH32(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['PLIST_ENTRY', 'PLIST_ENTRY']
        
        # Struct Members
        Flink: PLIST_ENTRY_32BIT
        Blink: PLIST_ENTRY_32BIT

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))

    class ARCH64(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['PLIST_ENTRY', 'PLIST_ENTRY']
        
        # Struct Members
        Flink: PLIST_ENTRY_64BIT
        Blink: PLIST_ENTRY_64BIT

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))

# Struct SINGLE_LIST_ENTRY
# Alias Names: _SINGLE_LIST_ENTRY
# Alias Pointer Names: *PSINGLE_LIST_ENTRY

def get_SINGLE_LIST_ENTRY(uc: Uc, address: int, em: EMU):
    if em.arch == 32:
        return SINGLE_LIST_ENTRY.ARCH32.from_buffer_copy(uc.mem_read(address, sizeof(SINGLE_LIST_ENTRY.ARCH32)))
    else:
        return SINGLE_LIST_ENTRY.ARCH64.from_buffer_copy(uc.mem_read(address, sizeof(SINGLE_LIST_ENTRY.ARCH64)))

# Struct Aliases:
# get__SINGLE_LIST_ENTRY = get_SINGLE_LIST_ENTRY

# Struct Pointers:
PSINGLE_LIST_ENTRY_32BIT = POINTER_32BIT
PSINGLE_LIST_ENTRY_64BIT = POINTER_64BIT

class SINGLE_LIST_ENTRY:

    class ARCH32(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['PSINGLE_LIST_ENTRY']
        lookUps = {}

        # Struct Members
        Next: PSINGLE_LIST_ENTRY_32BIT

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))

    class ARCH64(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['PSINGLE_LIST_ENTRY']
        lookUps = {}

        # Struct Members
        Next: PSINGLE_LIST_ENTRY_64BIT

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))


# Struct tagRECT
# Alias Names: RECT, NPRECT
# Alias Pointer Names: PRECT, LPRECT

def get_tagRECT(uc: Uc, address: int, em: EMU):
    return tagRECT.from_buffer_copy(uc.mem_read(address, sizeof(tagRECT)))

# Struct Aliases:
# get_RECT = get_tagRECT
# get_NPRECT = get_tagRECT

# Struct Pointers:
PRECT_32BIT = POINTER_32BIT
PRECT_64BIT = POINTER_64BIT
LPRECT_32BIT = POINTER_32BIT
LPRECT_64BIT = POINTER_64BIT

class tagRECT(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
    types = ['LONG', 'LONG', 'LONG', 'LONG']
    lookUps = {}

    # Struct Members
    left: LONG
    top: LONG
    right: LONG
    bottom: LONG

    def writeToMemory(self, uc: Uc, address: int):
        uc.mem_write(address, bytes(self))

# Struct FILETIME
# Alias Names: _FILETIME
# Alias Pointer Names: PFILETIME, LPFILETIME

def get_FILETIME(uc: Uc, address: int, em: EMU):
    return FILETIME.from_buffer_copy(uc.mem_read(address, sizeof(FILETIME)))

# Struct Aliases:
# get__FILETIME = get_FILETIME

# Struct Pointers:
PFILETIME_32BIT = POINTER_32BIT
PFILETIME_64BIT = POINTER_64BIT
LPFILETIME_32BIT = POINTER_32BIT
LPFILETIME_64BIT = POINTER_64BIT

class FILETIME(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
    types = ['DWORD', 'DWORD']
    lookUps = {}

    # Struct Members
    dwLowDateTime: DWORD
    dwHighDateTime: DWORD

    def writeToMemory(self, uc: Uc, address: int):
        uc.mem_write(address, bytes(self))

    def genTime(self):
        # time is in epoch 100 nanoseconds split into low and high
        timeEpoch = time_ns()
        highEndData = timeEpoch >> 32
        lowEndData = timeEpoch & 0xffffffff
        self.dwLowDateTime = lowEndData
        self.dwHighDateTime = highEndData

# Struct TIME_ZONE_INFORMATION
# Alias Names: _TIME_ZONE_INFORMATION
# Alias Pointer Names: *PTIME_ZONE_INFORMATION, *LPTIME_ZONE_INFORMATION

def get_TIME_ZONE_INFORMATION(uc: Uc, address: int, em: EMU):
    return TIME_ZONE_INFORMATION.from_buffer_copy(uc.mem_read(address, sizeof(TIME_ZONE_INFORMATION)))

# Struct Aliases:
# get__TIME_ZONE_INFORMATION = get_TIME_ZONE_INFORMATION

# Struct Pointers:
PTIME_ZONE_INFORMATION_32BIT = POINTER_32BIT
PTIME_ZONE_INFORMATION_64BIT = POINTER_64BIT
LPTIME_ZONE_INFORMATION_32BIT = POINTER_32BIT
LPTIME_ZONE_INFORMATION_64BIT = POINTER_64BIT

class TIME_ZONE_INFORMATION(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
    types = ['LONG', 'WCHAR', 'SYSTEMTIME', 'LONG', 'WCHAR', 'SYSTEMTIME', 'LONG']
    lookUps = {}

    # Struct Members
    Bias: LONG
    StandardName: WCHAR * 32
    StandardDate: SYSTEMTIME
    StandardBias: LONG
    DaylightName: WCHAR * 32
    DaylightDate: SYSTEMTIME
    DaylightBias: LONG

    def writeToMemory(self, uc: Uc, address: int):
        uc.mem_write(address, bytes(self))


# Struct REG_TZI_FORMAT
# Alias Names: _REG_TZI_FORMAT
# Alias Pointer Names:

def get_REG_TZI_FORMAT(uc: Uc, address: int, em: EMU):
    return REG_TZI_FORMAT.from_buffer_copy(uc.mem_read(address, sizeof(REG_TZI_FORMAT)))

# Struct Aliases:
# get__REG_TZI_FORMAT = get_REG_TZI_FORMAT

class REG_TZI_FORMAT(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
    types = ['LONG', 'LONG', 'LONG', 'SYSTEMTIME', 'SYSTEMTIME']
    lookUps = {}
    
    # Struct Members
    Bias: LONG
    StandardBias: LONG
    DaylightBias: LONG
    StandardDate: SYSTEMTIME
    DaylightDate: SYSTEMTIME

    def writeToMemory(self, uc: Uc, address: int):
        uc.mem_write(address, bytes(self))

# Struct STARTUPINFOA
# Alias Names:
# Alias Pointer Names: *LPSTARTUPINFOA

def get_STARTUPINFOA(uc: Uc, address: int, em: EMU):
        if em.arch == 32:
            return STARTUPINFOA.ARCH32.from_buffer_copy(uc.mem_read(address, sizeof(STARTUPINFOA.ARCH32)))
        else:
            return STARTUPINFOA.ARCH64.from_buffer_copy(uc.mem_read(address, sizeof(STARTUPINFOA.ARCH64)))

# Struct Pointers:
LPSTARTUPINFOA_32BIT = POINTER_32BIT
LPSTARTUPINFOA_64BIT = POINTER_64BIT

class STARTUPINFOA:

    class ARCH32(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['DWORD', 'LPSTR', 'LPSTR', 'LPSTR', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'WORD', 'WORD', 'LPBYTE', 'HANDLE', 'HANDLE', 'HANDLE']
        lookUps = {11: ReverseLookUps.StartupInfo.flags}

        # Struct Members
        cb: DWORD
        lpReserved: LPSTR_32BIT
        lpDesktop: LPSTR_32BIT
        lpTitle: LPSTR_32BIT
        dwX: DWORD
        dwY: DWORD
        dwXSize: DWORD
        dwYSize: DWORD
        dwXCountChars: DWORD
        dwYCountChars: DWORD
        dwFillAttribute: DWORD
        dwFlags: DWORD
        wShowWindow: WORD
        hStdInput: HANDLE_32BIT
        hStdOutput: HANDLE_32BIT
        hStdError: HANDLE_32BIT

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))

    class ARCH64(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['DWORD', 'LPSTR', 'LPSTR', 'LPSTR', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'WORD', 'WORD', 'LPBYTE', 'HANDLE', 'HANDLE', 'HANDLE']
        lookUps = {11: ReverseLookUps.StartupInfo.flags}

        # Struct Members
        cb: DWORD
        lpReserved: LPSTR_64BIT
        lpDesktop: LPSTR_64BIT
        lpTitle: LPSTR_64BIT
        dwX: DWORD
        dwY: DWORD
        dwXSize: DWORD
        dwYSize: DWORD
        dwXCountChars: DWORD
        dwYCountChars: DWORD
        dwFillAttribute: DWORD
        dwFlags: DWORD
        wShowWindow: WORD
        hStdInput: HANDLE_64BIT
        hStdOutput: HANDLE_64BIT
        hStdError: HANDLE_64BIT

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))

# Struct STARTUPINFOW
# Alias Names: _STARTUPINFOW
# Alias Pointer Names: *LPSTARTUPINFOW

def get_STARTUPINFOW(uc: Uc, address: int, em: EMU):
    if em.arch == 32:
        return STARTUPINFOW.ARCH32.from_buffer_copy(uc.mem_read(address, sizeof(STARTUPINFOW.ARCH32)))
    else:
        return STARTUPINFOW.ARCH64.from_buffer_copy(uc.mem_read(address, sizeof(STARTUPINFOW.ARCH64)))

# Struct Aliases:
# get__STARTUPINFOW = get_STARTUPINFOW

# Struct Pointers:
LPSTARTUPINFOW_32BIT = POINTER_32BIT
LPSTARTUPINFOW_64BIT = POINTER_64BIT

class STARTUPINFOW:

    class ARCH32(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['DWORD', 'LPWSTR', 'LPWSTR', 'LPWSTR', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'WORD', 'WORD', 'LPBYTE', 'HANDLE', 'HANDLE', 'HANDLE']
        lookUps = {11: ReverseLookUps.StartupInfo.flags}

        # Struct Members
        cb: DWORD
        lpReserved: LPWSTR_32BIT
        lpDesktop: LPWSTR_32BIT
        lpTitle: LPWSTR_32BIT
        dwX: DWORD
        dwY: DWORD
        dwXSize: DWORD
        dwYSize: DWORD
        dwXCountChars: DWORD
        dwYCountChars: DWORD
        dwFillAttribute: DWORD
        dwFlags: DWORD
        wShowWindow: WORD
        hStdInput: HANDLE_32BIT
        hStdOutput: HANDLE_32BIT
        hStdError: HANDLE_32BIT

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))

    class ARCH64(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['DWORD', 'LPWSTR', 'LPWSTR', 'LPWSTR', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'WORD', 'WORD', 'LPBYTE', 'HANDLE', 'HANDLE', 'HANDLE']
        lookUps = {11: ReverseLookUps.StartupInfo.flags}

        # Struct Members
        cb: DWORD
        lpReserved: LPWSTR_64BIT
        lpDesktop: LPWSTR_64BIT
        lpTitle: LPWSTR_64BIT
        dwX: DWORD
        dwY: DWORD
        dwXSize: DWORD
        dwYSize: DWORD
        dwXCountChars: DWORD
        dwYCountChars: DWORD
        dwFillAttribute: DWORD
        dwFlags: DWORD
        wShowWindow: WORD
        hStdInput: HANDLE_64BIT
        hStdOutput: HANDLE_64BIT
        hStdError: HANDLE_64BIT

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))


# Struct OBJECT_ATTRIBUTES
# Alias Names: _OBJECT_ATTRIBUTES
# Alias Pointer Names: POBJECT_ATTRIBUTES

def get_OBJECT_ATTRIBUTES(uc: Uc, address: int, em: EMU):
    if em.arch == 32:
        return OBJECT_ATTRIBUTES.ARCH32.from_buffer_copy(uc.mem_read(address, sizeof(OBJECT_ATTRIBUTES.ARCH32)))
    else:
        return OBJECT_ATTRIBUTES.ARCH64.from_buffer_copy(uc.mem_read(address, sizeof(OBJECT_ATTRIBUTES.ARCH64)))

# Struct Aliases:
# get__OBJECT_ATTRIBUTES = get_OBJECT_ATTRIBUTES

# Struct Pointers:
POBJECT_ATTRIBUTES_32BIT = POINTER_32BIT
POBJECT_ATTRIBUTES_64BIT = POINTER_64BIT

class OBJECT_ATTRIBUTES:

    class ARCH32(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['ULONG', 'HANDLE', 'PUNICODE_STRING', 'ULONG', 'PVOID', 'PVOID']
        lookUps = {3: ReverseLookUps.ObjectAttributes.Attributes}

        # Struct Members
        Length: ULONG
        RootDirectory: HANDLE_32BIT
        ObjectName: PUNICODE_STRING_32BIT
        Attributes: ULONG
        SecurityDescriptor: PVOID_32BIT
        SecurityQualityOfService: PVOID_32BIT

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))

    class ARCH64(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['ULONG', 'HANDLE', 'PUNICODE_STRING', 'ULONG', 'PVOID', 'PVOID']
        lookUps = {3: ReverseLookUps.ObjectAttributes.Attributes}

        # Struct Members
        Length: ULONG
        RootDirectory: HANDLE_64BIT
        ObjectName: PUNICODE_STRING_64BIT
        Attributes: ULONG
        SecurityDescriptor: PVOID_64BIT
        SecurityQualityOfService: PVOID_64BIT

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))


def get_LARGE_INTEGER(uc: Uc, address: int, em: EMU):
    return LARGE_INTEGER.from_buffer_copy(uc.mem_read(address, sizeof(LARGE_INTEGER)))

# Struct Aliases:
# get__LARGE_INTEGER = get_LARGE_INTEGER

# Struct Pointers:
PLARGE_INTEGER_32BIT = POINTER_32BIT
PLARGE_INTEGER_64BIT = POINTER_64BIT

class LARGE_INTEGER_Helpers:
    class u(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['DWORD','LONG']
        lookUps = {}

        # Struct Members
        LowPart: DWORD
        HighPart: LONG
    
    class DUMMYSTRUCTNAME(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['DWORD','LONG']
        lookUps = {}

        # Struct Members
        LowPart: DWORD
        HighPart: LONG

class LARGE_INTEGER(LittleEndianUnion, metaclass=UnionFieldsFromTypeHints):
    types = ['struct','struct','LONGLONG']
    lookUps = {}

    # Struct Members
    DUMMYSTRUCTNAME: LARGE_INTEGER_Helpers.DUMMYSTRUCTNAME
    u: LARGE_INTEGER_Helpers.u
    QuadPart: LONGLONG

    def writeToMemory(self, uc: Uc, address: int):
        uc.mem_write(address, bytes(self))

def get_ULARGE_INTEGER(uc: Uc, address: int, em: EMU):
    return LARGE_INTEGER.from_buffer_copy(uc.mem_read(address, sizeof(ULARGE_INTEGER)))

# Struct Aliases:
# get__ULARGE_INTEGER = get_ULARGE_INTEGER

# Struct Pointers:
PULARGE_INTEGER_32BIT = POINTER_32BIT
PULARGE_INTEGER_64BIT = POINTER_64BIT

class ULARGE_INTEGER_Helpers:
    class u(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['DWORD','DWORD']
        lookUps = {}

        # Struct Members
        LowPart: DWORD
        HighPart: DWORD

    class DUMMYSTRUCTNAME(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['DWORD','DWORD']
        lookUps = {}

        # Struct Members
        LowPart: DWORD
        HighPart: DWORD

class ULARGE_INTEGER(LittleEndianUnion, metaclass=UnionFieldsFromTypeHints):
    types = ['struct','ULONGLONG']
    lookUps = {}

    # Struct Members
    DUMMYSTRUCTNAME: ULARGE_INTEGER_Helpers.DUMMYSTRUCTNAME
    u: ULARGE_INTEGER_Helpers.u
    QuadPart: ULONGLONG

    def writeToMemory(self, uc: Uc, address: int):
        uc.mem_write(address, bytes(self))

# Struct GUID
# Alias Names: _GUID
# Alias Pointer Names:

def get_GUID(uc: Uc, address: int, em: EMU):
    return GUID.from_buffer_copy(uc.mem_read(address, sizeof(GUID)))

# Struct Aliases:
# get__GUID = get_GUID

class GUID(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
    types = ['ULONG', 'USHORT', 'USHORT', 'UCHAR']
    lookUps = {}

    # Struct Members
    Data1: ULONG
    Data2: USHORT
    Data3: USHORT
    Data4: UCHAR * 8

    def writeToMemory(self, uc: Uc, address: int):
        uc.mem_write(address, bytes(self))

    @classmethod
    def define(cls, Data1, Data2, Data3, *args, **kw):
        return cls(Data1, Data2, Data3, (UCHAR * 8)(*args), **kw)

    def __int__(self):
        value = self.Data1
        value <<= 16
        value |= self.Data2
        value <<= 16
        value |= self.Data3
        for byte in self.Data4:
            value <<= 8
            value |= byte
        # value <<= 64
        # value |= self.Data4
        return value

    def __eq__(self, value):
        if value is None:
            return False
        return int(self).__eq__(int(value))

    def __hash__(self):
        return int(self).__hash__()

    def to_ansi(self) -> str:
        """Return ANSI string representation with curly braces: {XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}"""
        # Data4 is 8 bytes: first two bytes -> fourth group (4 hex), remaining 6 bytes -> fifth group (12 hex)
        d1 = f"{int(self.Data1):08X}"
        d2 = f"{int(self.Data2):04X}"
        d3 = f"{int(self.Data3):04X}"
        d4_0 = f"{int(self.Data4[0]):02X}{int(self.Data4[1]):02X}"
        d4_1 = ''.join(f"{int(b):02X}" for b in self.Data4[2:])
        return "{" + f"{d1}-{d2}-{d3}-{d4_0}-{d4_1}" + "}"

    def __str__(self):
        return self.to_ansi()

    @classmethod
    def from_ansi(cls, s: str):
        """Parse ANSI GUID string (with or without braces) and return GUID instance."""
        if not isinstance(s, str):
            raise TypeError("GUID string must be str")
        s = s.strip()
        if s.startswith('{') and s.endswith('}'):
            s = s[1:-1]
        parts = s.split('-')
        if len(parts) != 5:
            raise ValueError("Invalid GUID format")
        p1, p2, p3, p4, p5 = parts
        if not (len(p1) == 8 and len(p2) == 4 and len(p3) == 4 and len(p4) == 4 and len(p5) == 12):
            raise ValueError("Invalid GUID parts lengths")
        Data1 = int(p1, 16)
        Data2 = int(p2, 16)
        Data3 = int(p3, 16)
        # p4 -> two bytes
        b4 = [int(p4[i:i+2], 16) for i in (0, 2)]
        # p5 -> six bytes
        b5 = [int(p5[i:i+2], 16) for i in range(0, 12, 2)]
        data4_bytes = b4 + b5
        return cls(Data1, Data2, Data3, (UCHAR * 8)(*data4_bytes))

class DEVPROPKEY(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
    fmtid: GUID
    pid: ULONG

    @classmethod
    def define(cls, Data1, Data2, Data3, *args, **kw):
        return cls(GUID(Data1, Data2, Data3, (UCHAR * 8)(*args[:8])), args[-1], **kw)

    def __int__(self):
        value = int(self.fmtid)
        value <<= 32
        value |= self.pid
        return value

    def __eq__(self, value):
        return int(self).__eq__(int(value))

    def __hash__(self):
        return int(self).__hash__()


class SP_DEVINFO_DATA:
    class ARCH32(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ["DWORD", "GUID", "DWORD", "ULONG_PTR"]
        lookUps = {}

        cbSize: DWORD
        ClassGuid: GUID
        DevInst: DWORD
        Reserved: ULONG_PTR_32BIT

    class ARCH64(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ["DWORD", "GUID", "DWORD", "ULONG_PTR"]
        lookUps = {}

        cbSize: DWORD
        ClassGuid: GUID
        DevInst: DWORD
        Reserved: ULONG_PTR_64BIT




# Struct SECURITY_ATTRIBUTES
# Alias Names: _SECURITY_ATTRIBUTES
# Alias Pointer Names: *PSECURITY_ATTRIBUTES, *LPSECURITY_ATTRIBUTES

def get_SECURITY_ATTRIBUTES(uc: Uc, address: int, em: EMU):
        if em.arch == 32:
            return SECURITY_ATTRIBUTES.ARCH32.from_buffer_copy(uc.mem_read(address, sizeof(SECURITY_ATTRIBUTES.ARCH32)))
        else:
            return SECURITY_ATTRIBUTES.ARCH64.from_buffer_copy(uc.mem_read(address, sizeof(SECURITY_ATTRIBUTES.ARCH64)))

# Struct Aliases:
# get__SECURITY_ATTRIBUTES = get_SECURITY_ATTRIBUTES

# Struct Pointers:
PSECURITY_ATTRIBUTES_32BIT = POINTER_32BIT
PSECURITY_ATTRIBUTES_64BIT = POINTER_64BIT
LPSECURITY_ATTRIBUTES_32BIT = POINTER_32BIT
LPSECURITY_ATTRIBUTES_64BIT = POINTER_64BIT

class SECURITY_ATTRIBUTES:

    class ARCH32(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['DWORD', 'LPVOID', 'BOOL']
        lookUps = {}

        # Struct Members
        nLength: DWORD
        lpSecurityDescriptor: LPVOID_32BIT
        bInheritHandle: BOOL

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))

    class ARCH64(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['DWORD', 'LPVOID', 'BOOL']
        lookUps = {}

        # Struct Members
        nLength: DWORD
        lpSecurityDescriptor: LPVOID_64BIT
        bInheritHandle: BOOL

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))

# Struct value_entA
# Alias Names: VALENTA
# Alias Pointer Names: *PVALENTA

def get_value_entA(uc: Uc, address: int, em: EMU):
        if em.arch == 32:
            return value_entA.ARCH32.from_buffer_copy(uc.mem_read(address, sizeof(value_entA.ARCH32)))
        else:
            return value_entA.ARCH64.from_buffer_copy(uc.mem_read(address, sizeof(value_entA.ARCH64)))

# Struct Aliases:
get_VALENTA = get_value_entA

# Struct Pointers:
PVALENTA_32BIT = POINTER_32BIT
PVALENTA_64BIT = POINTER_64BIT

class value_entA:

    class ARCH32(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['LPSTR', 'DWORD', 'DWORD_PTR', 'DWORD']
        lookUps = {}

        # Struct Members
        ve_valuename: LPSTR_32BIT
        ve_valuelen: DWORD
        ve_valueptr: DWORD_PTR_32BIT
        ve_type: DWORD

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))

    class ARCH64(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['LPSTR', 'DWORD', 'DWORD_PTR', 'DWORD']
        lookUps = {}

        # Struct Members
        ve_valuename: LPSTR_64BIT
        ve_valuelen: DWORD
        ve_valueptr: DWORD_PTR_64BIT
        ve_type: DWORD

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))

# Struct value_entW
# Alias Names: VALENTW
# Alias Pointer Names: *PVALENTW

def get_value_entW(uc: Uc, address: int, em: EMU):
    if em.arch == 32:
        return value_entW.ARCH32.from_buffer_copy(uc.mem_read(address, sizeof(value_entW.ARCH32)))
    else:
        return value_entW.ARCH64.from_buffer_copy(uc.mem_read(address, sizeof(value_entW.ARCH64)))

# Struct Aliases:
get_VALENTW = get_value_entW

# Struct Pointers:
PVALENTW_32BIT = POINTER_32BIT
PVALENTW_64BIT = POINTER_64BIT

class value_entW:

    class ARCH32(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['LPWSTR', 'DWORD', 'DWORD_PTR', 'DWORD']
        lookUps = {}

        # Struct Members
        ve_valuename: LPWSTR_32BIT
        ve_valuelen: DWORD
        ve_valueptr: DWORD_PTR_32BIT
        ve_type: DWORD

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))

    class ARCH64(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['LPWSTR', 'DWORD', 'DWORD_PTR', 'DWORD']
        lookUps = {}

        # Struct Members
        ve_valuename: LPWSTR_64BIT
        ve_valuelen: DWORD
        ve_valueptr: DWORD_PTR_64BIT
        ve_type: DWORD

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))

# Struct POINT
# Alias Names: NPPOINT
# Alias Pointer Names: POINT, PPOINT, LPPOINT

def get_POINT(uc: Uc, address: int, em: EMU):
    return POINT.from_buffer_copy(uc.mem_read(address, sizeof(POINT)))

# Struct Aliases:
# get_NPPOINT = get_POINT

# Struct Pointers:
POINT_32BIT = POINTER_32BIT
POINT_64BIT = POINTER_64BIT
PPOINT_32BIT = POINTER_32BIT
PPOINT_64BIT = POINTER_64BIT
LPPOINT_32BIT = POINTER_32BIT
LPPOINT_64BIT = POINTER_64BIT

class POINT(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
    types = ['LONG', 'LONG']
    lookUps = {}

    # Struct Members
    x: LONG
    y: LONG

    def writeToMemory(self, uc: Uc, address: int):
        uc.mem_write(address, bytes(self))


# Struct LASTINPUTINFO
# Alias Pointer Names: PLASTINPUTINFO, LPLASTINPUTINFO

class LASTINPUTINFO(UcStructure, metaclass=StructFieldsFromTypeHints):
    types = ['UINT', 'DWORD']
    lookUps = {}

    # Struct Members
    cbSize: UINT
    dwTime: DWORD

# critsec_structs.py

class CRITICAL_SECTION32(C.Structure):
    _fields_ = [
        ("DebugInfo",     C.c_uint32),
        ("LockCount",     C.c_int32),
        ("RecursionCount",C.c_int32),
        ("OwningThread",  C.c_uint32),
        ("LockSemaphore", C.c_uint32),
        ("SpinCount",     C.c_uint32),
    ]

class CRITICAL_SECTION64(C.Structure):
    _fields_ = [
        ("DebugInfo",     C.c_uint64),
        ("LockCount",     C.c_int32),
        ("RecursionCount",C.c_int32),
        ("OwningThread",  C.c_uint64),
        ("LockSemaphore", C.c_uint64),
        ("SpinCount",     C.c_uint64),
    ]

# ---- instantiate seeded object (arch from em) ----
def newCriticalSection(em,mySpin):
    if getattr(em, "arch", 32) == 64:
        cs = CRITICAL_SECTION64()
        cs.DebugInfo      = 0xFFFFFFFFFFFFFFFF
    else:
        cs = CRITICAL_SECTION32()
        cs.DebugInfo     = 0xFFFFFFFF
    cs.LockCount      = -1
    cs.RecursionCount = 0
    cs.OwningThread   = 0
    cs.LockSemaphore  = 0
    cs.SpinCount      = mySpin
    return cs

def writeCriticalSection(uc, address: int, mySpin,em):
    cs = newCriticalSection(em,mySpin)
    uc.mem_write(address, bytes(cs))
    return cs

def getCriticalSection(uc, address: int, em):
    if getattr(em, "arch", 32) == 64:
        buf = uc.mem_read(address, C.sizeof(CRITICAL_SECTION64))
        return CRITICAL_SECTION64.from_buffer_copy(buf)
    else:
        buf = uc.mem_read(address, C.sizeof(CRITICAL_SECTION32))
        return CRITICAL_SECTION32.from_buffer_copy(buf)


# Struct MSG
# Alias Names: tagMSG, NPMSG
# Alias Pointer Names: PMSG, LPMSG


class CPINFO3(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
    # One entry per *field*, in order
    types   = ['UINT', 'BYTE[2]', 'BYTE[12]']
    lookUps = {}

    # Struct members
    MaxCharSize: UINT
    DefaultChar: BYTE * 2
    LeadByte:    BYTE * 12

    def writeToMemory(self, uc: Uc, address: int):
        uc.mem_write(address, bytes(self))

    def initAnsiSingleByte(self):
        """
        Initialize as a generic single-byte ANSI code page (e.g. CP 1252):
        - MaxCharSize = 1
        - DefaultChar = '?\\0'
        - No lead byte ranges
        """
        self.MaxCharSize = 1
        self.DefaultChar[0] = ord('?')
        self.DefaultChar[1] = 0
        for i in range(12):
            self.LeadByte[i] = 0

def get_CPINFO(uc: Uc, address: int, em: EMU):
    return CPINFO.from_buffer_copy(uc.mem_read(address, sizeof(CPINFO)))

# --- CPINFO --------------------------------------------------------------
# WinAPI:
# typedef struct _CPINFO {
#   UINT MaxCharSize;
#   BYTE DefaultChar[2];
#   BYTE LeadByte[12];
# } CPINFO, *LPCPINFO;

class CPINFO(C.Structure):
    _fields_ = [
        ("MaxCharSize", C.c_uint32),      # UINT
        ("DefaultChar", C.c_ubyte * 2),   # BYTE[2]
        ("LeadByte",    C.c_ubyte * 12),  # BYTE[12]
    ]

    # For makeStructVals:
    #   - one entry per field, in the same order as _fields_
    #   - strings here are just your own meta-types, not ctypes
    types   = ['UINT', 'BYTE[2]', 'BYTE[12]']
    lookUps = {}  # no reverse lookups for CPINFO
    names   = ['MaxCharSize', 'DefaultChar', 'LeadByte']

    def writeToMemory(self, uc: Uc, address: int):
        uc.mem_write(address, bytes(self))

def newCPInfo(em=None, codePage=0):
    # CP_ACP == 0
    if codePage == 0:
        codePage = getattr(em, "acp", 0x4e4)  # fallback to 1252 like your trace

    ci = CPINFO()
    ci.DefaultChar[0] = ord('?')
    ci.DefaultChar[1] = 0

    if codePage == 65001:  # CP_UTF8
        ci.MaxCharSize = 4
    elif codePage in (932, 936, 949, 950, 951, 1361):  # common DBCS
        ci.MaxCharSize = 2
        ci.LeadByte[0] = 0x81
        ci.LeadByte[1] = 0xFE
        # rest stays 0 (ctypes zero-inits)
    else:
        ci.MaxCharSize = 1

    return ci


def writeCPInfo(uc: Uc, address: int, em=None, codePage=0):
    """
    Serialize CPINFO to guest memory at 'address' and return the struct.
    StartupInfo-style helper.
    """
    ci = newCPInfo(em, codePage)
    uc.mem_write(address, bytes(ci))
    return ci


def getCPInfo(uc: Uc, address: int, em=None):
    """
    Read a CPINFO struct back from guest memory.
    Equivalent to your get_DISPLAY_DEVICEA/W helpers.
    """
    buf = uc.mem_read(address, C.sizeof(CPINFO))
    return CPINFO.from_buffer_copy(buf)



class CPINFO2(C.Structure):
    _fields_ = [
        ("MaxCharSize", C.c_uint32),
        ("DefaultChar", C.c_ubyte * 2),
        ("LeadByte",    C.c_ubyte * 12),
    ]
    # sizeof(CPINFO) == 4 + 2 + 12 = 18 bytes on both x86/x64 (no pointers)


def newCPInfo(em=None, codePage=0):
    """
    Construct a CPINFO for a single-byte ANSI codepage.
    Right now we treat all codepages as SBCS: MaxCharSize = 1, no lead byte ranges.
    If you ever care about DBCS (e.g. 932), special-case it here.
    """
    ci = CPINFO()
    ci.MaxCharSize = 1
    ci.DefaultChar[0] = ord('?')
    ci.DefaultChar[1] = 0
    for i in range(12):
        ci.LeadByte[i] = 0
    return ci


def writeCPInfo(uc, address: int, em=None, codePage=0):
    """
    Serialize CPINFO to guest memory at 'address'.
    """
    ci = newCPInfo(em, codePage)
    uc.mem_write(address, bytes(ci))
    return ci


def getCPInfoStruct(uc, address: int, em=None):
    """
    Read a CPINFO struct back from guest memory.
    Useful for logging/inspection, not required by the API itself.
    """
    buf = uc.mem_read(address, C.sizeof(CPINFO))
    return CPINFO.from_buffer_copy(buf)


# ----- 32-bit guest (x86) -----
class STARTUPINFO32(C.Structure):
    _fields_ = [
        ("cb",             C.c_uint32),  # size in bytes of this struct
        ("lpReserved",     C.c_uint32),  # LPSTR/LPWSTR (pointer)
        ("lpDesktop",      C.c_uint32),  # LPSTR/LPWSTR
        ("lpTitle",        C.c_uint32),  # LPSTR/LPWSTR
        ("dwX",            C.c_uint32),
        ("dwY",            C.c_uint32),
        ("dwXSize",        C.c_uint32),
        ("dwYSize",        C.c_uint32),
        ("dwXCountChars",  C.c_uint32),
        ("dwYCountChars",  C.c_uint32),
        ("dwFillAttribute",C.c_uint32),
        ("dwFlags",        C.c_uint32),
        ("wShowWindow",    C.c_uint16),
        ("cbReserved2",    C.c_uint16),
        ("lpReserved2",    C.c_uint32),  # LPBYTE
        ("hStdInput",      C.c_uint32),  # HANDLE
        ("hStdOutput",     C.c_uint32),  # HANDLE
        ("hStdError",      C.c_uint32),  # HANDLE
    ]
    # Expected size on x86: 0x44 (68 bytes)

class STARTUPINFOEX32(C.Structure):
    _fields_ = [
        ("StartupInfo",    STARTUPINFO32),
        ("lpAttributeList",C.c_uint32),  # LPPROC_THREAD_ATTRIBUTE_LIST
    ]
    # Expected size on x86: 0x48 (72 bytes)

# ----- 64-bit guest (x64) -----
# On x64, pointers/HANDLEs are 8 bytes and aligned to 8. We insert explicit padding
# so the numeric layout matches Windows.
class STARTUPINFO64(C.Structure):
    _fields_ = [
        ("cb",             C.c_uint32),  # 0x00
        ("_pad1",          C.c_uint32),  # 0x04..0x07 -> align next to 8 bytes
        ("lpReserved",     C.c_uint64),  # 0x08
        ("lpDesktop",      C.c_uint64),  # 0x10
        ("lpTitle",        C.c_uint64),  # 0x18
        ("dwX",            C.c_uint32),  # 0x20
        ("dwY",            C.c_uint32),  # 0x24
        ("dwXSize",        C.c_uint32),  # 0x28
        ("dwYSize",        C.c_uint32),  # 0x2C
        ("dwXCountChars",  C.c_uint32),  # 0x30
        ("dwYCountChars",  C.c_uint32),  # 0x34
        ("dwFillAttribute",C.c_uint32),  # 0x38
        ("dwFlags",        C.c_uint32),  # 0x3C
        ("wShowWindow",    C.c_uint16),  # 0x40
        ("cbReserved2",    C.c_uint16),  # 0x42
        ("_pad2",          C.c_uint32),  # 0x44..0x47 -> align next pointer
        ("lpReserved2",    C.c_uint64),  # 0x48
        ("hStdInput",      C.c_uint64),  # 0x50
        ("hStdOutput",     C.c_uint64),  # 0x58
        ("hStdError",      C.c_uint64),  # 0x60
    ]
    # Expected size on x64: 0x68 (104 bytes)

class STARTUPINFOEX64(C.Structure):
    _fields_ = [
        ("StartupInfo",     STARTUPINFO64),
        ("lpAttributeList", C.c_uint64),  # 8-byte pointer
    ]
    # Expected size on x64: 0x70 (112 bytes)

# ---- helpers that mirror your CriticalSection utilities ----
def newStartupInfo(em,  ex=False):
    is64 = getattr(em, "arch", 32) == 64
    if ex:
        si = STARTUPINFOEX64() if is64 else STARTUPINFOEX32()
        # Per docs, cb is the size of the embedded STARTUPINFO, not the EX wrapper
        si.StartupInfo.cb = C.sizeof(STARTUPINFO64 if is64 else STARTUPINFO32)
        return si
    else:
        si = STARTUPINFO64() if is64 else STARTUPINFO32()
        si.cb = C.sizeof(si)

        # Everything else defaults to 0 / NULL, which is correct for most CRTs.

        # Optional “nice” bits that don’t hurt:
        # si.dwFlags     = 0                 # no special flags
        # si.wShowWindow = 0                 # SW_HIDE/SW_SHOWNORMAL; 0 = use default
        # si.hStdInput   = 0                 # you can later map pseudo handles here
        # si.hStdOutput  = 0
        # si.hStdError   = 0

        # IMPORTANT: leave cbReserved2 = 0 and lpReserved2 = 0 unless you *really*
        # know how to construct the CRT inherited-handle table. The CRT will parse
        # lpReserved2 when non-NULL and assume the first DWORD is handle count.
        # In your emulator, zero is safest.

        return si

def writeStartupInfo(uc, address: int, em, ex=False):
    si = newStartupInfo(em, ex=ex)
    uc.mem_write(address, bytes(si))
    return si


def getStartupInfo(uc, address: int, em, ex=False):
    is64 = getattr(em, "arch", 32) == 64
    if ex:
        buf = uc.mem_read(address, C.sizeof(STARTUPINFOEX64 if is64 else STARTUPINFOEX32))
        return (STARTUPINFOEX64 if is64 else STARTUPINFOEX32).from_buffer_copy(buf)
    else:
        buf = uc.mem_read(address, C.sizeof(STARTUPINFO64 if is64 else STARTUPINFO32))
        return (STARTUPINFO64 if is64 else STARTUPINFO32).from_buffer_copy(buf)



ENV_BLOCK_BASE_W = 0x3500A000
ENV_BLOCK_BASE_A = 0x3500B000
ENV_BLOCK_SIZE   = 0x1000  # at least one page



# ---- Winsock constants ----
WSADESCRIPTION_LEN = 256
WSASYS_STATUS_LEN  = 128

# ----- 32-bit guest (x86) -----
# winsock2.h (x86): strings first, then iMax*, then pointer
class WSADATA32(C.Structure):
    _fields_ = [
        ("wVersion",      C.c_uint16),
        ("wHighVersion",  C.c_uint16),
        ("szDescription", C.c_char * (WSADESCRIPTION_LEN + 1)),
        ("szSystemStatus",C.c_char * (WSASYS_STATUS_LEN  + 1)),
        ("iMaxSockets",   C.c_uint16),
        ("iMaxUdpDg",     C.c_uint16),
        ("lpVendorInfo",  C.c_uint32),   # char*
    ]

# ----- 64-bit guest (x64) -----
# winsock2.h (x64): iMax*, pointer first, then strings
class WSADATA64(C.Structure):
    _fields_ = [
        ("wVersion",      C.c_uint16),
        ("wHighVersion",  C.c_uint16),
        ("iMaxSockets",   C.c_uint16),
        ("iMaxUdpDg",     C.c_uint16),
        ("lpVendorInfo",  C.c_uint64),   # char*
        ("szDescription", C.c_char * (WSADESCRIPTION_LEN + 1)),
        ("szSystemStatus",C.c_char * (WSASYS_STATUS_LEN  + 1)),
    ]


def _ensure_bytes(s):
    if isinstance(s, bytes):
        return s
    return (s or "").encode("ascii", "ignore")

def _clamp_makeword(x):
    # Accept either MAKEWORD-style 0xMMmm or (major << 8) | minor and clamp to 2.2
    if x is None:
        return 0x0202
    try:
        v = int(x) & 0xFFFF
    except Exception:
        v = 0x0202
    # Highest we claim is 2.2; if caller asked lower, we mirror it
    req_major = v & 0x00FF
    req_minor = (v >> 8) & 0x00FF
    major = min(req_major if req_major else 2, 2)
    minor = min(req_minor if req_minor else 2, 2)
    return (minor << 8) | major  # MAKEWORD(major, minor)


def newWSAData(em, wVersionRequested=0x0202, desc=b"WinSock 2.2", status=b"Running"):
    is64 = getattr(em, "arch", 32) == 64

    # Select the right struct class you already defined (WSADATA32/WSADATA64)
    WSAD = WSADATA64 if is64 else WSADATA32
    d = WSAD()

    vr = (wVersionRequested or 0x0202) & 0xFFFF
    d.wVersion = vr
    d.wHighVersion = vr
    d.iMaxSockets = 0xFFFF
    d.iMaxUdpDg  = 0xFFFF
    d.lpVendorInfo = 0

    # --- safe string fill (NO slice-assign) ---
    db = desc if isinstance(desc, (bytes, bytearray)) else (desc or "").encode("ascii", "ignore")
    sb = status if isinstance(status, (bytes, bytearray)) else (status or "").encode("ascii", "ignore")

    # truncate to field capacity (not counting the trailing NUL we add)
    db = db[:WSADESCRIPTION_LEN]
    sb = sb[:WSASYS_STATUS_LEN]

    # assign the entire field; ctypes will copy bytes and keep remaining bytes zeroed
    d.szDescription = db + b"\x00"
    d.szSystemStatus = sb + b"\x00"
    # ------------------------------------------
    # print ("new WSADATA")
    return d

def writeWSAData(uc, address: int, em, wVersionRequested=0x0202, desc=b"WinSock 2.2", status=b"Running"):
    d = newWSAData(em, wVersionRequested=wVersionRequested, desc=desc, status=status)
    uc.mem_write(address, bytes(d))
    # print ("wrote WSADATA")
    return d


def getWSAData(uc, address: int, em):
    is64 = getattr(em, "arch", 32) == 64
    T = WSADATA64 if is64 else WSADATA32
    buf = uc.mem_read(address, C.sizeof(T))
    return T.from_buffer_copy(buf)

class OFSTRUCT(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
    types = ['BYTE', 'BYTE', 'WORD', 'WORD', 'WORD', 'CHAR[128]']
    lookUps = {}
    cBytes: UBYTE
    fFixedDisk: UBYTE
    nErrCode: WORD
    Reserved1: WORD
    Reserved2: WORD
    szPathName: CHAR * 128

class DOCINFO32(C.Structure):
    _fields_ = [('cbSize', C.c_int32), ('lpszDocName', C.c_uint32), ('lpszOutput', C.c_uint32), ('lpszDatatype', C.c_uint32), ('fwType', C.c_uint32)]
    types = ['int', 'LPCSTR', 'LPCSTR', 'LPCSTR', 'DWORD']
    lookUps = {4: {0: '0', 1: 'DI_APPBANDING', 2: 'DI_ROPS_READ_DESTINATION'}}

class DOCINFO64(C.Structure):
    _fields_ = [('cbSize', C.c_int32), ('lpszDocName', C.c_uint64), ('lpszOutput', C.c_uint64), ('lpszDatatype', C.c_uint64), ('fwType', C.c_uint32)]
    types = ['int', 'LPCSTR', 'LPCSTR', 'LPCSTR', 'DWORD']
    lookUps = {4: {0: '0', 1: 'DI_APPBANDING', 2: 'DI_ROPS_READ_DESTINATION'}}


class SP_DEVICE_INTERFACE_DATA:
    class ARCH32(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['DWORD', 'GUID', 'DWORD', 'ULONG_PTR']
        lookUps = {2: {1: 'SPINT_ACTIVE', 2: 'SPINT_DEFAULT', 4: 'SPINT_REMOVED'}}
        cbSize: DWORD
        InterfaceClassGuid: GUID
        Flags: DWORD
        Reserved: ULONG_PTR_32BIT

    class ARCH64(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['DWORD', 'GUID', 'DWORD', 'ULONG_PTR']
        lookUps = {2: {1: 'SPINT_ACTIVE', 2: 'SPINT_DEFAULT', 4: 'SPINT_REMOVED'}}
        cbSize: DWORD
        InterfaceClassGuid: GUID
        Flags: DWORD
        Reserved: ULONG_PTR_64BIT


class EmuEnvManager:
    def __init__(self):
        self.envBlockBaseW = 0
        self.envBlockBaseA = 0

        drive = emuSimVals.drive_letter.rstrip('\\')
        userName = emuSimVals.getUserName()
        userProfile = drive + '\\Users\\' + userName

        # You can expand this dict if you want more realism
        self.envVars = {
            "PATH":                 drive + r"\Windows\System32",
            "SYSTEMROOT":           drive + r"\Windows",
            "COMSPEC":              drive + r"\Windows\System32\cmd.exe",
            "TEMP":                 drive + r"\Windows\Temp",
            "USERNAME":             userName,
            "PROCESSOR_ARCHITECTURE": "x86",
            "SYSTEMDRIVE":          drive,
            "WINDIR":               drive + r"\Windows",
            "USERPROFILE":          userProfile,
            "APPDATA":              userProfile + r"\AppData\Roaming",
            "LOCALAPPDATA":         userProfile + r"\AppData\Local",
            "PROGRAMDATA":          drive + r"\ProgramData",
            "ALLUSERSPROFILE":       drive + r"\ProgramData",
            "PUBLIC":               drive + r"\Users\Public",
            "TMP":                  drive + r"\Windows\Temp",
        }

    def _buildEnvBlockW(self):
        # print ("_buildEnvBlockW")
        try:
            # "Var=Value\0" ... "\0"
            s = u"".join(f"{k}={v}\0" for k, v in self.envVars.items()) + u"\0"
            # print ("_buildEnvBlockW",s)
            return s.encode("utf-16le")
        except Exception as e:
            print (e,traceback.format_exc())
    def _buildEnvBlockA(self):
        s = "".join(f"{k}={v}\0" for k, v in self.envVars.items()) + "\0"
        return s.encode("ascii", errors="replace")

    def ensureEnvBlockW(self, uc, maps):
        # print ("ensureEnvBlockW")
        try:
            if self.envBlockBaseW:
                return self.envBlockBaseW, maps
            raw = self._buildEnvBlockW()
            size = ENV_BLOCK_SIZE
            base = ENV_BLOCK_BASE_W
            # register in your MemoryMap and map in Unicorn
            
            maps.add("envBlockW", base, size)
            
            uc.mem_map(base, size)
            uc.mem_write(base, raw)

            self.envBlockBaseW = base
            # print ("ensureEnvBlockW base", hex(base))

            return base,maps
        except Exception as e:
            print (e,traceback.format_exc())

    def ensureEnvBlockA(self, uc, maps):
        if self.envBlockBaseA:
            return self.envBlockBaseA, maps

        raw = self._buildEnvBlockA()
        size = ENV_BLOCK_SIZE
        base = ENV_BLOCK_BASE_A

        maps.add("envBlockA", base, size)
        uc.mem_map(base, size)
        uc.mem_write(base, raw)

        self.envBlockBaseA = base
        return base,maps

envManager = EmuEnvManager()

def doGetEnvironmentStringsW(uc, em,maps):
    # print ("doGetEnvironmentStringsW")
    try:
        base,maps = envManager.ensureEnvBlockW(uc, maps)
        # uc.reg_write(UC_X86_REG_EAX, base)
        # print ("doGetEnvironmentStringsW", hex(base))
        
        return base,maps
    except Exception as e:
        print (e,traceback.format_exc())

def doGetEnvironmentStringsA(uc, em,maps):
    base,maps = envManager.ensureEnvBlockA(uc, maps)
    # uc.reg_write(UC_X86_REG_EAX, base)
    return base,maps



def get_MSG(uc: Uc, address: int, em: EMU):
    if em.arch == 32:
        return MSG.ARCH32.from_buffer_copy(uc.mem_read(address, sizeof(MSG.ARCH32)))
    else:
        return MSG.ARCH64.from_buffer_copy(uc.mem_read(address, sizeof(MSG.ARCH64)))

# Struct Aliases:
# get_tagMSG = get_MSG
# get_NPMSG = get_MSG

# Struct Pointers:
PMSG_32BIT = POINTER_32BIT
PMSG_64BIT = POINTER_64BIT
LPMSG_32BIT = POINTER_32BIT
LPMSG_64BIT = POINTER_64BIT

class MSG:

    class ARCH32(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['HWND', 'UINT', 'WPARAM', 'LPARAM', 'DWORD', 'POINT', 'DWORD']
        lookUps = {}

        # Struct Members
        hwnd: HWND_32BIT
        message: UINT
        wParam: WPARAM_32BIT
        lParam: LPARAM_32BIT
        time: DWORD
        pt: POINT
        lPrivate: DWORD

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))

    class ARCH64(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['HWND', 'UINT', 'WPARAM', 'LPARAM', 'DWORD', 'POINT', 'DWORD']
        lookUps = {}

        # Struct Members
        hwnd: HWND_64BIT
        message: UINT
        wParam: WPARAM_64BIT
        lParam: LPARAM_64BIT
        time: DWORD
        pt: POINT
        lPrivate: DWORD

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))



#------------------------------------------------------------------------

# Struct SYSTEM_LOGICAL_PROCESSOR_INFORMATION
# Alias Names: _SYSTEM_LOGICAL_PROCESSOR_INFORMATION
# Alias Pointer Names:  *PSYSTEM_LOGICAL_PROCESSOR_INFORMATION, *LPSYSTEM_LOGICAL_PROCESSOR_INFORMATION;

def non_writing_get_SYSTEM_LOGICAL_PROCESSOR_INFORMATION(em: EMU):
    payload = bytearray()

    if em.arch == 32:
        structClass = SYSTEM_LOGICAL_PROCESSOR_INFORMATION.ARCH32
    else:
        structClass = SYSTEM_LOGICAL_PROCESSOR_INFORMATION.ARCH64

    def addEntry(mask, relationship, cacheLevel=0, cacheSize=0):
        entry = structClass()
        entry.GetProcessorInfo(mask, relationship, cacheLevel, cacheSize)
        payload.extend(bytes(entry))

    # Now we can define the topology
    # First, start with the cores
    addEntry(mask=0x03, relationship=0)   # Core 1 (thread 0, 1)
    addEntry(mask=0x0C, relationship=0)   # Core 2 (thread 2, 3)
    addEntry(mask=0x30, relationship=0)   # Core 3 (thread 4, 5)
    addEntry(mask=0xC0, relationship=0)   # Core 4 (thread 6, 7)

    # Secondly, the processor caches
    for mask in [0x03, 0x0C, 0x30, 0xC0]:
        addEntry(mask=mask, relationship=2, cacheLevel=1, cacheSize=32768)    # 32KB L1 Data
        addEntry(mask=mask, relationship=2, cacheLevel=2, cacheSize=262144)   # 256KB L2
    addEntry(mask=0xFF, relationship=2, cacheLevel=3, cacheSize=8388608)      # 8MB Shared L3

    # Finally, some containers
    addEntry(mask=0xFF, relationship=1) # NUMA Node 0 (covers entire affinity)
    addEntry(mask=0xFF, relationship=3) # Physical Package Socket 0

    return len(payload)

def get_SYSTEM_LOGICAL_PROCESSOR_INFORMATION(uc: Uc, address: int, em: EMU):
    currentAddress = address
    totalLength = 0

    # JUST FOR DEBUGGING
    payload = bytearray()
    # END DEBUGGING

    if em.arch == 32:
        structClass = SYSTEM_LOGICAL_PROCESSOR_INFORMATION.ARCH32
    else:
        structClass = SYSTEM_LOGICAL_PROCESSOR_INFORMATION.ARCH64

    def writeEntry(mask, relationship, cacheLevel=0, cacheSize=0):
        # Make a processor instance, write it to memory, then update the address tracker and the total bytes counter
        nonlocal currentAddress, totalLength
        info = structClass()
        entrySize = info.GetProcessorInfo(mask, relationship, cacheLevel, cacheSize)

        uc.mem_write(currentAddress, bytes(info))

        # JUST FOR DEBUGGING
        payload.extend(bytes(info))
        # END DEBUGGING


        currentAddress += entrySize
        totalLength += entrySize

    # Now we can define the topology
    # First, start with the cores
    writeEntry(mask=0x03, relationship=0)   # Core 1 (thread 0, 1)
    writeEntry(mask=0x0C, relationship=0)   # Core 2 (thread 2, 3)
    writeEntry(mask=0x30, relationship=0)   # Core 3 (thread 4, 5)
    writeEntry(mask=0xC0, relationship=0)   # Core 4 (thread 6, 7)

    # Secondly, the processor caches
    for mask in [0x03, 0x0C, 0x30, 0xC0]:
        writeEntry(mask=mask, relationship=2, cacheLevel=1, cacheSize=32768)    # 32KB L1 Data
        writeEntry(mask=mask, relationship=2, cacheLevel=2, cacheSize=262144)   # 256KB L2
    writeEntry(mask=0xFF, relationship=2, cacheLevel=3, cacheSize=8388608)      # 8MB Shared L3

    # Finally, some containers
    writeEntry(mask=0xFF, relationship=1) # NUMA Node 0 (covers entire affinity)
    writeEntry(mask=0xFF, relationship=3) # Physical Package Socket 0

    # JUST FOR DEBUGGING
    bytes(payload)
    # END DEBUGGING

    return totalLength

# Struct Aliases:
# get__SYSTEM_LOGICAL_PROCESSOR_INFORMATION = get_SYSTEM_LOGICAL_PROCESSOR_INFORMATION

# Struct Pointers:
# PDISPLAY_32BIT = POINTER_32BIT
# PDISPLAY_64BIT = POINTER_64BIT
# LPDISPLAY_32BIT = POINTER_32BIT
# LPDISPLAY_64BIT = POINTER_64BIT

class ProcessorCore(LittleEndianStructure):
    _fields_ = [
        ("Flags", BYTE)
    ]

class NumaNode(LittleEndianStructure):
    _fields_ = [
        ("NodeNumber", DWORD)
    ]

class CacheDescriptor(LittleEndianStructure):
    _fields_ = [
        ("Level", BYTE),
        ("Associativity", BYTE),
        ("LineSize", WORD),
        ("Size", DWORD),
        ("Type", INT)  # PROCESSOR_CACHE_TYPE enum
    ]

class DUMMYUNIONNAME(LittleEndianUnion):
    _fields_ = [
        ("ProcessorCore", ProcessorCore),
        ("NumaNode", NumaNode),
        ("Cache", CacheDescriptor),
        ("Reserved", ULONGLONG * 2)  # Ensures the union stays exactly 16 bytes
    ]

class SYSTEM_LOGICAL_PROCESSOR_INFORMATION:
    class BASE:
        # ARCH32 and ARCH64 will just inherit this GetProcessorInfo function and use it
        def GetProcessorInfo(self, mask: int, relationship: int, cacheLevel=0, cacheSize=0):
            self.ProcessorMask = mask
            self.Relationship = relationship

            if relationship == 0:
                self.DummyUnionName.ProcessorCore.Flags = 1
            elif relationship == 1:
                self.DummyUnionName.NumaNode.NodeNumber = 0
            elif relationship == 2:
                self.DummyUnionName.Cache.Level = cacheLevel
                self.DummyUnionName.Cache.Associativity = 8 if cacheLevel < 3 else 16
                self.DummyUnionName.Cache.LineSize = 64
                self.DummyUnionName.Cache.Size = cacheSize
                self.DummyUnionName.Cache.Type = 1 if cacheLevel == 1 else 0
            elif relationship == 3:
                self.DummyUnionName.ProcessorCore.Flags = 0
            return ctypes.sizeof(self)


    class ARCH32(LittleEndianStructure, BASE):
        _fields_ = [
            ("ProcessorMask", ctypes.c_uint32),  # 32-bit ULONG_PTR
            ("Relationship", INT),  # LOGICAL_PROCESSOR_RELATIONSHIP enum
            ("DummyUnionName", DUMMYUNIONNAME),  # The 16-byte fixed classic union
        ]


        def OLD_GetProcessorInfo(self, uc: Uc, address: int, dummyType, count=2, cacheType=1):
            self.ProcessorMask = ULONG_PTR_32BIT(count)
            uc.mem_write(address, pack('<I', self.ProcessorMask))
            # objLength will be added to with each variable to track the size of the overall object as it is formed
            objLength = sizeof(ctypes.c_uint32(count))

            self.Relationship = dummyType  # dummyType is a LOGICAL_PROCESSOR_RELATIONSHIP enum value
            if (dummyType == 0):  # RelationProcessorCore
                self.DummyUnionName = ProcessorCore
                self.DummyUnionName.Flags = ctypes.c_byte(0x0)
                objLength += sizeof(self.DummyUnionName.Flags)
                uc.mem_write(address, pack('<B', self.DummyUnionName.Flags.value))
            if (dummyType == 1):  # RelationNumaNode
                self.DummyUnionName = NumaNode
                self.DummyUnionName.NodeNumber = ctypes.c_uint32(0)
                objLength += sizeof(self.DummyUnionName.NodeNumber)
                uc.mem_write(address, pack('<I', self.DummyUnionName.NodeNumber.value))
            if (dummyType == 2):  # RelationCache
                self.DummyUnionName = CacheDescriptor
                # Hardcoded values from a real machine; can change these to be randomized or such later
                # cacheType is just an internal value used to pick a "profile" of hardcoded cache stats
                if (cacheType == 1):
                    self.DummyUnionName.Level = ctypes.c_byte(1)
                    objLength += sizeof(self.DummyUnionName.Level)

                    self.DummyUnionName.Associativity = ctypes.c_byte(0x8)
                    objLength += sizeof(self.DummyUnionName.Associativity)

                    self.DummyUnionName.LineSize = ctypes.c_ushort(64)
                    objLength += sizeof(self.DummyUnionName.LineSize)

                    self.DummyUnionName.Size = ctypes.c_uint32(262144)
                    objLength += sizeof(self.DummyUnionName.Size)

                    self.DummyUnionName.Type = ctypes.c_int32(1)
                    objLength += sizeof(self.DummyUnionName.Type)
                if (cacheType == 2):
                    self.DummyUnionName.Level = ctypes.c_byte(2)
                    objLength += sizeof(self.DummyUnionName.Level)

                    self.DummyUnionName.Associativity = ctypes.c_byte(0x4)
                    objLength += sizeof(self.DummyUnionName.Associativity)

                    self.DummyUnionName.LineSize = ctypes.c_ushort(64)
                    objLength += sizeof(self.DummyUnionName.LineSize)

                    self.DummyUnionName.Size = ctypes.c_uint32(262144)
                    objLength += sizeof(self.DummyUnionName.Size)

                    self.DummyUnionName.Type = ctypes.c_int32(0)
                    objLength += sizeof(self.DummyUnionName.Type)
                if (cacheType == 3):
                    self.DummyUnionName.Level = ctypes.c_byte(3)
                    objLength += sizeof(self.DummyUnionName.Level)

                    self.DummyUnionName.Associativity = ctypes.c_byte(0x10)
                    objLength += sizeof(self.DummyUnionName.Associativity)

                    self.DummyUnionName.LineSize = ctypes.c_ushort(64)
                    objLength += sizeof(self.DummyUnionName.LineSize)

                    self.DummyUnionName.Size = ctypes.c_uint32(16777216)
                    objLength += sizeof(self.DummyUnionName.Size)

                    self.DummyUnionName.Type = ctypes.c_int32(0)
                    objLength += sizeof(self.DummyUnionName.Type)
                if (cacheType == 4):  # This is just an alternate version of level 1 with a different type
                    self.DummyUnionName.Level = ctypes.c_byte(1)
                    objLength += sizeof(self.DummyUnionName.Level)

                    self.DummyUnionName.Associativity = ctypes.c_byte(0x8)
                    objLength += sizeof(self.DummyUnionName.Associativity)

                    self.DummyUnionName.LineSize = ctypes.c_ushort(64)
                    objLength += sizeof(self.DummyUnionName.LineSize)

                    self.DummyUnionName.Size = ctypes.c_uint32(262144)
                    objLength += sizeof(self.DummyUnionName.Size)

                    self.DummyUnionName.Type = ctypes.c_int32(2)
                    objLength += sizeof(self.DummyUnionName.Type)
            if (dummyType == 3):  # RelationProcessorPackage
                self.DummyUnionName = DUMMYUNIONNAME()  # ProcessorPackage means there's nothing here
            try:
                uc.mem_write(address, pack('<I', self.DummyUnionName.Level))
                uc.mem_write(address, pack('<I', self.DummyUnionName.Associativity))
                uc.mem_write(address, pack('<I', self.DummyUnionName.LineSize))
                uc.mem_write(address, pack('<I', self.DummyUnionName.Size))
                uc.mem_write(address, pack('<I', self.DummyUnionName.Type))
            except Exception as e:
                pass
            return objLength

    class ARCH64(LittleEndianStructure, BASE):
        _fields_ = [
            ("ProcessorMask", ctypes.c_uint64),  # 64-bit ULONG_PTR
            ("Relationship", INT),  # LOGICAL_PROCESSOR_RELATIONSHIP enum
            ("DummyUnionName", DUMMYUNIONNAME),  # The 16-byte fixed classic union
        ]

        def OLD_GetProcessorInfo(self, uc: Uc, address: int, dummyType, count=2, cacheType=1):
            # self.ProcessorMask = hex(count)
            self.ProcessorMask = ULONG_PTR_64BIT(count)
            uc.mem_write(address, pack('<I', self.ProcessorMask))
            # objLength will be added to with each variable to track the size of the overall object as it is formed
            objLength = sizeof(ctypes.c_uint64(count))

            self.Relationship = dummyType  # dummyType is a LOGICAL_PROCESSOR_RELATIONSHIP enum value
            if (dummyType == 0):  # RelationProcessorCore
                self.DummyUnionName = ProcessorCore
                self.DummyUnionName.Flags = ctypes.c_byte(0x0)
                objLength += sizeof(self.DummyUnionName.Flags)
                uc.mem_write(address, pack('<B', self.DummyUnionName.Flags.value))
            if (dummyType == 1):  # RelationNumaNode
                self.DummyUnionName = NumaNode
                self.DummyUnionName.NodeNumber = ctypes.c_uint64(0)
                objLength += sizeof(self.DummyUnionName.NodeNumber)
                uc.mem_write(address, pack('<I', self.DummyUnionName.NodeNumber.value))
            if (dummyType == 2):  # RelationCache
                self.DummyUnionName = CacheDescriptor
                # Hardcoded some values for now; can change these to be randomized or such later
                # cacheType is just an internal value used to pick a "profile" of hardcoded cache stats
                if (cacheType == 1):
                    self.DummyUnionName.Level = ctypes.c_byte(1)
                    objLength += sizeof(self.DummyUnionName.Level)

                    self.DummyUnionName.Associativity = ctypes.c_byte(0x8)
                    objLength += sizeof(self.DummyUnionName.Associativity)

                    self.DummyUnionName.LineSize = ctypes.c_ushort(64)
                    objLength += sizeof(self.DummyUnionName.LineSize)

                    self.DummyUnionName.Size = ctypes.c_uint64(262144)
                    objLength += sizeof(self.DummyUnionName.Size)

                    self.DummyUnionName.Type = ctypes.c_int64(1)
                    objLength += sizeof(self.DummyUnionName.Type)
                if (cacheType == 2):
                    self.DummyUnionName.Level = ctypes.c_byte(2)
                    objLength += sizeof(self.DummyUnionName.Level)

                    self.DummyUnionName.Associativity = ctypes.c_byte(0x4)
                    objLength += sizeof(self.DummyUnionName.Associativity)

                    self.DummyUnionName.LineSize = ctypes.c_ushort(64)
                    objLength += sizeof(self.DummyUnionName.LineSize)

                    self.DummyUnionName.Size = ctypes.c_uint64(262144)
                    objLength += sizeof(self.DummyUnionName.Size)

                    self.DummyUnionName.Type = ctypes.c_int64(0)
                    objLength += sizeof(self.DummyUnionName.Type)
                if (cacheType == 3):
                    self.DummyUnionName.Level = ctypes.c_byte(3)
                    objLength += sizeof(self.DummyUnionName.Level)

                    self.DummyUnionName.Associativity = ctypes.c_byte(0x10)
                    objLength += sizeof(self.DummyUnionName.Associativity)

                    self.DummyUnionName.LineSize = ctypes.c_ushort(64)
                    objLength += sizeof(self.DummyUnionName.LineSize)

                    self.DummyUnionName.Size = ctypes.c_uint64(16777216)
                    objLength += sizeof(self.DummyUnionName.Size)

                    self.DummyUnionName.Type = ctypes.c_int64(0)
                    objLength += sizeof(self.DummyUnionName.Type)
                if (cacheType == 4):  # This is just an alternate version of level 1 with a different type
                    self.DummyUnionName.Level = ctypes.c_byte(1)
                    objLength += sizeof(self.DummyUnionName.Level)

                    self.DummyUnionName.Associativity = ctypes.c_byte(0x8)
                    objLength += sizeof(self.DummyUnionName.Associativity)

                    self.DummyUnionName.LineSize = ctypes.c_ushort(64)
                    objLength += sizeof(self.DummyUnionName.LineSize)

                    self.DummyUnionName.Size = ctypes.c_uint64(262144)
                    objLength += sizeof(self.DummyUnionName.Size)

                    self.DummyUnionName.Type = ctypes.c_int64(2)
                    objLength += sizeof(self.DummyUnionName.Type)
            if (dummyType == 3):  # RelationProcessorPackage
                self.DummyUnionName = DUMMYUNIONNAME()  # ProcessorPackage means there's nothing here
            try:
                uc.mem_write(address, pack('<I', self.DummyUnionName.Level))
                uc.mem_write(address, pack('<I', self.DummyUnionName.Associativity))
                uc.mem_write(address, pack('<I', self.DummyUnionName.LineSize))
                uc.mem_write(address, pack('<I', self.DummyUnionName.Size))
                uc.mem_write(address, pack('<I', self.DummyUnionName.Type))
            except Exception as e:
                pass
            return objLength

KAFFINITY_32 = ctypes.c_uint32
KAFFINITY_64 = ctypes.c_uint64

class GroupAffinity:
    class ARCH32(LittleEndianStructure):
        _pack_ = 4
        _fields_ = [
            ("Mask", KAFFINITY_32),  # Auto-scales natively via 32-bit/64-bit execution contexts
            ("Group", WORD),
            ("Reserved", WORD * 3)
        ]
    class ARCH64(LittleEndianStructure):
        _pack_ = 8
        _fields_ = [
            ("Mask", KAFFINITY_64),  # Auto-scales natively via 32-bit/64-bit execution contexts
            ("Group", WORD),
            ("Reserved", WORD * 3)
        ]

class GroupMaskUnion_32(LittleEndianUnion):
    _pack_ = 4
    _fields_ = [
        ("GroupMask", GroupAffinity.ARCH32),
        ("GroupMasks", GroupAffinity.ARCH32 * 1)
    ]

class GroupMaskUnion_64(LittleEndianUnion):
    _pack_ = 8
    _fields_ = [
        ("GroupMask", GroupAffinity.ARCH64),
        ("GroupMasks", GroupAffinity.ARCH64 * 1)
    ]

class ProcessorRelationship:
    class ARCH32(LittleEndianStructure):
        _pack_ = 4
        _fields_ = [
            ("Flags", BYTE),
            ("EfficiencyClass", BYTE),
            ("Reserved", BYTE * 20),  # Correct Windows SDK sizing
            ("GroupCount", WORD),
            ("GroupMask", GroupAffinity.ARCH32 * 1)  # Variable trailing array pattern
        ]
    class ARCH64(LittleEndianStructure):
        _pack_ = 8
        _fields_ = [
            ("Flags", BYTE),
            ("EfficiencyClass", BYTE),
            ("Reserved", BYTE * 20),  # Correct Windows SDK sizing
            ("GroupCount", WORD),
            ("GroupMask", GroupAffinity.ARCH64 * 1)  # Variable trailing array pattern
        ]

class NumaNodeRelationship:
    class ARCH32(LittleEndianStructure):
        _pack_ = 4
        _anonymous_ = ("DUMMYUNIONNAME",)
        _fields_ = [
            ("NodeNumber", DWORD),
            ("Reserved", BYTE * 18),
            ("GroupCount", WORD),
            ("DUMMYUNIONNAME", GroupMaskUnion_32)
        ]
    class ARCH64(LittleEndianStructure):
        _pack_ = 8
        _anonymous_ = ("DUMMYUNIONNAME",)
        _fields_ = [
            ("NodeNumber", DWORD),
            ("Reserved", BYTE * 18),
            ("GroupCount", WORD),
            ("DUMMYUNIONNAME", GroupMaskUnion_64)
        ]

class ProcessorGroupInfo:
    class ARCH32(LittleEndianStructure):
        _pack_ = 4
        _fields_ = [
            ("MaximumProcessorCount", BYTE),
            ("ActiveProcessorCount", BYTE),
            ("Reserved", BYTE * 38),
            ("ActiveProcessorMask", KAFFINITY_32)
        ]
    class ARCH64(LittleEndianStructure):
        _pack_ = 8
        _fields_ = [
            ("MaximumProcessorCount", BYTE),
            ("ActiveProcessorCount", BYTE),
            ("Reserved", BYTE * 38),
            ("ActiveProcessorMask", ctypes.c_uint64)
        ]

class GroupRelationship:
    class ARCH32(LittleEndianStructure):
        _pack_ = 4
        _fields_ = [
            ("MaximumGroupCount", WORD),
            ("ActiveGroupCount", WORD),
            ("Reserved", BYTE * 20),
            ("GroupInfo", ProcessorGroupInfo.ARCH32 * 1)
        ]
    class ARCH64(LittleEndianStructure):
        _pack_ = 8
        _fields_ = [
            ("MaximumGroupCount", WORD),
            ("ActiveGroupCount", WORD),
            ("Reserved", BYTE * 20),
            ("GroupInfo", ProcessorGroupInfo.ARCH64 * 1)
        ]

class CacheRelationship:
    class ARCH32(LittleEndianStructure):
        _pack_ = 4
        _anonymous_ = ("DUMMYUNIONNAME",)
        _fields_ = [
            ("Level", BYTE),
            ("Associativity", BYTE),
            ("LineSize", WORD),
            ("CacheSize", DWORD),
            ("Type", DWORD),
            ("Reserved", BYTE * 18),
            ("GroupCount", WORD),
            ("DUMMYUNIONNAME", GroupMaskUnion_32)
        ]
    class ARCH64(LittleEndianStructure):
        _pack_ = 8
        _anonymous_ = ("DUMMYUNIONNAME",)
        _fields_ = [
            ("Level", BYTE),
            ("Associativity", BYTE),
            ("LineSize", WORD),
            ("CacheSize", DWORD),
            ("Type", DWORD),
            ("Reserved", BYTE * 18),
            ("GroupCount", WORD),
            ("DUMMYUNIONNAME", GroupMaskUnion_64)
        ]

class DUMMYUNIONNAMEEX_32(LittleEndianUnion):
    _fields_ = [
        ("Processor", ProcessorRelationship.ARCH32),
        ("NumaNode", NumaNodeRelationship.ARCH32),
        ("Cache", CacheRelationship.ARCH32),
        ("Group", GroupRelationship.ARCH32)
    ]
class DUMMYUNIONNAMEEX_64(LittleEndianUnion):
    _fields_ = [
        ("Processor", ProcessorRelationship.ARCH64),
        ("NumaNode", NumaNodeRelationship.ARCH64),
        ("Cache", CacheRelationship.ARCH64),
        ("Group", GroupRelationship.ARCH64)
    ]

class SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX:
    class BASE:
        def GetProcessorInfo(self, em: EMU, mask: int, relationship: int, cacheLevel=0, cacheSize=0):
            self.Relationship = relationship

            # Define some size maps to handle the dynamic size calculation
            SizeMaps = {
                32: {
                    0: 44,  # Core
                    1: 44,  # NumaNode
                    2: 52,  # Cache
                    3: 44,  # Package
                    4: 76  # Group
                },
                64: {
                    0: 48,  # Core
                    1: 48,  # NumaNode
                    2: 56,  # Cache
                    3: 48,  # Package
                    4: 80  # Group
                }
            }
            self.Size = SizeMaps[em.arch].get(relationship, 32)

            if relationship in (0,3):
                self.DummyUnionName.Processor.Flags = 1 if relationship == 0 else 0
                self.DummyUnionName.Processor.EfficiencyClass = 0
                self.DummyUnionName.Processor.GroupCount = 1
                self.DummyUnionName.Processor.GroupMask[0].Group = 0
                self.DummyUnionName.Processor.GroupMask[0].Mask = mask
            elif relationship == 1:
                self.DummyUnionName.NumaNode.NodeNumber = 0
                self.DummyUnionName.NumaNode.GroupCount = 1
                self.DummyUnionName.NumaNode.Group = 0
                self.DummyUnionName.NumaNode.Mask = mask
            elif relationship == 2:
                self.DummyUnionName.Cache.Level = cacheLevel
                self.DummyUnionName.Cache.Associativity = 8 if cacheLevel < 3 else 16
                self.DummyUnionName.Cache.LineSize = 64
                self.DummyUnionName.Cache.CacheSize = cacheSize
                self.DummyUnionName.Cache.Type = 1 if cacheLevel == 1 else 0
                self.DummyUnionName.Cache.GroupCount = 1
                self.DummyUnionName.Cache.GroupMask.Group = 0
                self.DummyUnionName.Cache.GroupMask.Mask = mask
            elif relationship == 4:
                self.DummyUnionName.Group.MaximumGroupCount = 1
                self.DummyUnionName.Group.ActiveGroupCount = 1
                self.DummyUnionName.Group.GroupInfo[0].MaximumProcessorCount = 64
                self.DummyUnionName.Group.GroupInfo[0].ActiveProcessorCount = bin(mask).count('1')
                self.DummyUnionName.Group.GroupInfo[0].ActiveProcessorMask = mask
            return self.Size


    class ARCH32(LittleEndianStructure, BASE):
        # Struct Members
        _fields_ = [
            ("Relationship", INT),
            ("Size", DWORD),
            ("DummyUnionName", DUMMYUNIONNAMEEX_32)
        ]
        def OLD_GetProcessorInfo(self, uc: Uc, address: int, dummyType, count=2, cacheType=1):
            #self.ProcessorMask = ULONG_PTR_32BIT(count)
            #uc.mem_write(address, pack('<I', self.ProcessorMask))
            # objLength will be added to with each variable to track the size of the overall object as it is formed
            #objLength = sizeof(ctypes.c_uint32(count))

            self.Relationship = dummyType  # dummyType is a LOGICAL_PROCESSOR_RELATIONSHIP enum value
            if (dummyType == 0):  # RelationProcessorCore
                self.DummyUnionName = ProcessorRelationship.ARCH32  # ProcessorPackage means make a ProcessorRelationship
                self.DummyUnionName.Flags = ctypes.c_byte(0)
                self.DummyUnionName.EfficiencyClass = ctypes.c_byte(0)
                self.DummyUnionName.Reserved = ctypes.c_byte(0)     # Should be 20 bytes long
                self.DummyUnionName.GroupCount = ctypes.c_uint16(1)
                self.DummyUnionName.GroupMask = GroupAffinity.ARCH32
                if count == 1:
                    self.DummyUnionName.GroupMask.Mask = ctypes.c_ulong(1)
                elif count == 2:
                    self.DummyUnionName.GroupMask.Mask = ctypes.c_ulong(2)
                elif count == 3:
                    self.DummyUnionName.GroupMask.Mask = ctypes.c_ulong(4)
                elif count == 4:
                    self.DummyUnionName.GroupMask.Mask = ctypes.c_ulong(8)
                self.DummyUnionName.GroupMask.Group = ctypes.c_uint16(0)
                self.DummyUnionName.GroupMask.Reserved = ctypes.c_uint16(0) #Should be 3 words long
            if (dummyType == 1):  # RelationNumaNode
                self.DummyUnionName = NumaNodeRelationship.ARCH32
                self.DummyUnionName.NodeNumber = ctypes.c_uint32(0)
                self.DummyUnionName.Reserved = ctypes.c_byte(0) # Should be 18 bytes
                self.DummyUnionName.GroupCount = ctypes.c_uint16(0)
                self.DummyUnionName.GroupMask = GroupAffinity.ARCH32
                self.DummyUnionName.GroupMask.Mask = ctypes.c_ulong(0)
                self.DummyUnionName.GroupMask.Group = ctypes.c_uint16(0)
                self.DummyUnionName.GroupMask.Reserved = ctypes.c_uint16(0)  # Should be 3 words long
            if (dummyType == 2):  # RelationCache
                self.DummyUnionName = CacheRelationship.ARCH32
                # Hardcoded values from a real machine; can change these to be randomized or such later
                # cacheType is just an internal value used to pick a "profile" of hardcoded cache stats
                if (cacheType == 1):
                    self.DummyUnionName.Level = ctypes.c_byte(1)
                    self.DummyUnionName.Associativity = ctypes.c_byte(0x8)
                    self.DummyUnionName.LineSize = ctypes.c_ushort(64)
                    self.DummyUnionName.Size = ctypes.c_uint32(32768)
                    self.DummyUnionName.Type = ctypes.c_int32(1)
                if (cacheType == 2):
                    self.DummyUnionName.Level = ctypes.c_byte(2)
                    self.DummyUnionName.Associativity = ctypes.c_byte(0x4)
                    self.DummyUnionName.LineSize = ctypes.c_ushort(64)
                    self.DummyUnionName.Size = ctypes.c_uint32(262144)
                    self.DummyUnionName.Type = ctypes.c_int32(0)
                if (cacheType == 3):
                    self.DummyUnionName.Level = ctypes.c_byte(3)
                    self.DummyUnionName.Associativity = ctypes.c_byte(0x10)
                    self.DummyUnionName.LineSize = ctypes.c_ushort(64)
                    self.DummyUnionName.Size = ctypes.c_uint32(16777216)
                    self.DummyUnionName.Type = ctypes.c_int32(0)
                if (cacheType == 4):  # This is just an alternate version of level 1 with a different type
                    self.DummyUnionName.Level = ctypes.c_byte(1)
                    self.DummyUnionName.Associativity = ctypes.c_byte(0x8)
                    self.DummyUnionName.LineSize = ctypes.c_ushort(64)
                    self.DummyUnionName.Size = ctypes.c_uint32(262144)
                    self.DummyUnionName.Type = ctypes.c_int32(2)

                self.DummyUnionName.GroupMask.Mask = ctypes.c_ulong(1)
                self.DummyUnionName.GroupMask.Group = ctypes.c_uint16(0)
                self.DummyUnionName.GroupMask.Reserved = ctypes.c_uint16(0)
            if (dummyType == 3):  # RelationProcessorPackage
                self.DummyUnionName = ProcessorRelationship.ARCH32  # ProcessorPackage means make a ProcessorRelationship
                self.DummyUnionName.Flags = ctypes.c_byte(0)
                self.DummyUnionName.EfficiencyClass = ctypes.c_byte(0)
                self.DummyUnionName.Reserved = ctypes.c_byte(0)     # Should be 20 bytes long
                self.DummyUnionName.GroupCount = ctypes.c_uint16(1)
                self.DummyUnionName.GroupMask = GroupAffinity.ARCH32
                self.DummyUnionName.GroupMask.Mask = ctypes.c_ulong(15)
                self.DummyUnionName.GroupMask.Group = ctypes.c_uint16(0)
                self.DummyUnionName.GroupMask.Reserved = ctypes.c_uint16(0) #Should be 3 words long
            if (dummyType == 4):  # RelationGroup
                self.DummyUnionName = GroupRelationship.ARCH32
                self.DummyUnionName.MaximumGroupCount = ctypes.c_uint16(1)
                self.DummyUnionName.ActiveGroupCount = ctypes.c_uint16(1)
                self.DummyUnionName.Reserved = ctypes.c_byte(0) # Should be 20 bytes long
                self.DummyUnionName.GroupInfo = ProcessorGroupInfo.ARCH32
                self.DummyUnionName.GroupInfo.MaximumProcessorCount = ctypes.c_byte(4)
                self.DummyUnionName.GroupInfo.ActiveProcessorCount = ctypes.c_byte(4)
                self.DummyUnionName.GroupInfo.Reserved = ctypes.c_byte(0)   # Should be 38 bytes long
                self.DummyUnionName.GroupInfo.ActiveProcessorMask = ctypes.c_ulong(15)
            if (dummyType == 5):  # RelationProcessorDie
                self.DummyUnionName = DUMMYUNIONNAME()  # ProcessorDie did not show up in test data
            if (dummyType == 6):  # RelationNumaNodeEx
                self.DummyUnionName = NumaNodeRelationship().ARCH32
                self.DummyUnionName.NodeNumber = ctypes.c_uint32(0)
                self.DummyUnionName.Reserved = ctypes.c_byte(0) # Should be 18 bytes
                self.DummyUnionName.GroupCount = ctypes.c_uint16(0)
                self.DummyUnionName.GroupMask = GroupAffinity.ARCH32
                self.DummyUnionName.GroupMask.Mask = ctypes.c_ulong(0)
                self.DummyUnionName.GroupMask.Group = ctypes.c_uint16(0)
                self.DummyUnionName.GroupMask.Reserved = ctypes.c_uint16(0)  # Should be 3 words long
            if (dummyType == 7):  # RelationProcessorModule
                self.DummyUnionName = DUMMYUNIONNAME()  # Not observed

            self.Size = sizeof(self)
            structBytes = bytes(self)
            try:
                uc.mem_write(address, structBytes)
            except Exception as e:
                pass
            return self.Size


    class ARCH64(LittleEndianStructure, BASE):
        _fields_ = [
            ("Relationship", INT),
            ("Size", DWORD),
            ("DummyUnionName", DUMMYUNIONNAMEEX_64)
        ]
        def OLD_GetProcessorInfo(self, uc: Uc, address: int, dummyType, count=2, cacheType=1):
            # self.ProcessorMask = hex(count)
            self.Relationship = dummyType  # dummyType is a LOGICAL_PROCESSOR_RELATIONSHIP enum value
            if (dummyType == 0):  # RelationProcessorCore
                self.DummyUnionName = ProcessorRelationship.ARCH64  # ProcessorPackage means make a ProcessorRelationship
                self.DummyUnionName.Flags = ctypes.c_byte(0)
                self.DummyUnionName.EfficiencyClass = ctypes.c_byte(0)
                self.DummyUnionName.Reserved = ctypes.c_byte(0)     # Should be 20 bytes long
                self.DummyUnionName.GroupCount = ctypes.c_uint16(1)
                self.DummyUnionName.GroupMask = GroupAffinity.ARCH64
                if count == 1:
                    self.DummyUnionName.GroupMask.Mask = ctypes.c_ulonglong(1)
                elif count == 2:
                    self.DummyUnionName.GroupMask.Mask = ctypes.c_ulonglong(2)
                elif count == 3:
                    self.DummyUnionName.GroupMask.Mask = ctypes.c_ulonglong(4)
                elif count == 4:
                    self.DummyUnionName.GroupMask.Mask = ctypes.c_ulonglong(8)
                self.DummyUnionName.GroupMask.Group = ctypes.c_uint16(0)
                self.DummyUnionName.GroupMask.Reserved = ctypes.c_uint16(0) #Should be 3 words long
            if (dummyType == 1):  # RelationNumaNode
                self.DummyUnionName = NumaNodeRelationship.ARCH64
                self.DummyUnionName.NodeNumber = ctypes.c_uint32(0)
                self.DummyUnionName.Reserved = ctypes.c_byte(0) # Should be 18 bytes
                self.DummyUnionName.GroupCount = ctypes.c_uint16(0)
                self.DummyUnionName.GroupMask = GroupAffinity.ARCH64
                self.DummyUnionName.GroupMask.Mask = ctypes.c_ulonglong(0)
                self.DummyUnionName.GroupMask.Group = ctypes.c_uint16(0)
                self.DummyUnionName.GroupMask.Reserved = ctypes.c_uint16(0)  # Should be 3 words long
            if (dummyType == 2):  # RelationCache
                self.DummyUnionName = CacheRelationship.ARCH64
                # Hardcoded values from a real machine; can change these to be randomized or such later
                # cacheType is just an internal value used to pick a "profile" of hardcoded cache stats
                if (cacheType == 1):
                    self.DummyUnionName.Level = ctypes.c_byte(1)
                    self.DummyUnionName.Associativity = ctypes.c_byte(0x8)
                    self.DummyUnionName.LineSize = ctypes.c_ushort(64)
                    self.DummyUnionName.Size = ctypes.c_uint32(32768)
                    self.DummyUnionName.Type = ctypes.c_int32(1)
                if (cacheType == 2):
                    self.DummyUnionName.Level = ctypes.c_byte(2)
                    self.DummyUnionName.Associativity = ctypes.c_byte(0x4)
                    self.DummyUnionName.LineSize = ctypes.c_ushort(64)
                    self.DummyUnionName.Size = ctypes.c_uint32(262144)
                    self.DummyUnionName.Type = ctypes.c_int32(0)
                if (cacheType == 3):
                    self.DummyUnionName.Level = ctypes.c_byte(3)
                    self.DummyUnionName.Associativity = ctypes.c_byte(0x10)
                    self.DummyUnionName.LineSize = ctypes.c_ushort(64)
                    self.DummyUnionName.Size = ctypes.c_uint32(16777216)
                    self.DummyUnionName.Type = ctypes.c_int32(0)
                if (cacheType == 4):  # This is just an alternate version of level 1 with a different type
                    self.DummyUnionName.Level = ctypes.c_byte(1)
                    self.DummyUnionName.Associativity = ctypes.c_byte(0x8)
                    self.DummyUnionName.LineSize = ctypes.c_ushort(64)
                    self.DummyUnionName.Size = ctypes.c_uint32(262144)
                    self.DummyUnionName.Type = ctypes.c_int32(2)

                self.DummyUnionName.GroupMask.Mask = ctypes.c_longlong(1)
                self.DummyUnionName.GroupMask.Group = ctypes.c_uint16(0)
                self.DummyUnionName.GroupMask.Reserved = ctypes.c_uint16(0)

            if (dummyType == 3):  # RelationProcessorPackage
                self.DummyUnionName = ProcessorRelationship.ARCH64  # ProcessorPackage means make a ProcessorRelationship
                self.DummyUnionName.Flags = ctypes.c_byte(0)
                self.DummyUnionName.EfficiencyClass = ctypes.c_byte(0)
                self.DummyUnionName.Reserved = ctypes.c_byte(0)     # Should be 20 bytes long
                self.DummyUnionName.GroupCount = ctypes.c_uint16(1)
                self.DummyUnionName.GroupMask = GroupAffinity.ARCH64
                self.DummyUnionName.GroupMask.Mask = ctypes.c_ulonglong(15)
                self.DummyUnionName.GroupMask.Group = ctypes.c_uint16(0)
                self.DummyUnionName.GroupMask.Reserved = ctypes.c_uint16(0) #Should be 3 words long
            if (dummyType == 4):  # RelationGroup
                self.DummyUnionName = GroupRelationship.ARCH64
                self.DummyUnionName.MaximumGroupCount = ctypes.c_uint16(1)
                self.DummyUnionName.ActiveGroupCount = ctypes.c_uint16(1)
                self.DummyUnionName.Reserved = ctypes.c_byte(0) # Should be 20 bytes long
                self.DummyUnionName.GroupInfo = ProcessorGroupInfo.ARCH64
                self.DummyUnionName.GroupInfo.MaximumProcessorCount = ctypes.c_byte(4)
                self.DummyUnionName.GroupInfo.ActiveProcessorCount = ctypes.c_byte(4)
                self.DummyUnionName.GroupInfo.Reserved = ctypes.c_byte(0)   # Should be 38 bytes long
                self.DummyUnionName.GroupInfo.ActiveProcessorMask = ctypes.c_ulonglong(15)
            if (dummyType == 5):  # RelationProcessorDie
                self.DummyUnionName = DUMMYUNIONNAME()  # ProcessorDie did not show up in test data
            if (dummyType == 6):  # RelationNumaNodeEx
                self.DummyUnionName = NumaNodeRelationship.ARCH64
                self.DummyUnionName.NodeNumber = ctypes.c_uint32(0)
                self.DummyUnionName.Reserved = ctypes.c_byte(0) # Should be 18 bytes
                self.DummyUnionName.GroupCount = ctypes.c_uint16(0)
                self.DummyUnionName.GroupMask = GroupAffinity.ARCH64
                self.DummyUnionName.GroupMask.Mask = ctypes.c_ulonglong(0)
                self.DummyUnionName.GroupMask.Group = ctypes.c_uint16(0)
                self.DummyUnionName.GroupMask.Reserved = ctypes.c_uint16(0)  # Should be 3 words long
            if (dummyType == 7):  # RelationProcessorModule
                self.DummyUnionName = DUMMYUNIONNAME()  # Not observed

            self.Size = sizeof(self)
            structBytes = bytes(self)
            try:
                uc.mem_write(address, structBytes)
            except Exception as e:
                pass

            return self.Size

def get_SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX(uc: Uc, address: int, em: EMU, relationshipFilter):

    currentAddress = address
    totalLength = 0

    # JUST FOR DEBUGGING
    payload = bytearray()
    # END DEBUGGING

    RelationALL = 0xFFFF

    if em.arch == 32:
        structClass = SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX.ARCH32
    else:
        structClass = SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX.ARCH64

    def writeEntryEx(mask, relationship, cacheLevel=0, cacheSize=0):
        nonlocal currentAddress, totalLength
        if relationshipFilter == RelationALL or relationshipFilter == relationship:
            info = structClass()
            entrySize = info.GetProcessorInfo(em, mask, relationship, cacheLevel, cacheSize)

            serializedData = bytes(info)[:entrySize]

            uc.mem_write(currentAddress, serializedData)

            # JUST FOR DEBUGGING
            payload.extend(serializedData)
            # END DEBUGGING

            currentAddress += entrySize
            totalLength += entrySize

    # Now, we define the topology
    # First, we define core blocks
    writeEntryEx(relationship=0, mask=0x03)
    writeEntryEx(relationship=0, mask=0x0C)
    writeEntryEx(relationship=0, mask=0x30)
    writeEntryEx(relationship=0, mask=0xC0)

    # Secondly, we define the cache blocks now
    for m in [0x03, 0x0C, 0x30, 0xC0]:
        writeEntryEx(relationship=2, mask=m, cacheLevel=1, cacheSize=32768)
        writeEntryEx(relationship=2, mask=m, cacheLevel=2, cacheSize=262144)
    writeEntryEx(relationship=2, mask=0xFF, cacheLevel=3, cacheSize=8388608)

    # Finally, let's define the NUMA, Package, and Processor Group blocks
    writeEntryEx(relationship=1, mask=0xFF)
    writeEntryEx(relationship=3, mask=0xFF)
    writeEntryEx(relationship=4, mask=0xFF)

    # JUST FOR DEBUGGING
    bytes(payload)
    # END DEBUGGING

    return totalLength

def non_writing_get_SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX(em: EMU, relationshipFilter):
    payload = bytearray()

    RelationALL = 0xFFFF

    if em.arch == 32:
        structClass = SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX.ARCH32
    else:
        structClass = SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX.ARCH64

    def addEntry(mask, relationship, cacheLevel=0, cacheSize=0):
        if relationshipFilter == RelationALL or relationshipFilter == relationship:
            info = structClass()
            entrySize = info.GetProcessorInfo(em, mask, relationship, cacheLevel, cacheSize)

            serializedData = bytes(info)[:entrySize]

            # JUST FOR DEBUGGING
            payload.extend(serializedData)
            # END DEBUGGING

    # Now, we define the topology
    # First, we define core blocks
    addEntry(relationship=0, mask=0x03)
    addEntry(relationship=0, mask=0x0C)
    addEntry(relationship=0, mask=0x30)
    addEntry(relationship=0, mask=0xC0)

    # Secondly, we define the cache blocks now
    for m in [0x03, 0x0C, 0x30, 0xC0]:
        addEntry(relationship=2, mask=m, cacheLevel=1, cacheSize=32768)
        addEntry(relationship=2, mask=m, cacheLevel=2, cacheSize=262144)
    addEntry(relationship=2, mask=0xFF, cacheLevel=3, cacheSize=8388608)

    # Finally, let's define the NUMA, Package, and Processor Group blocks
    addEntry(relationship=1, mask=0xFF)
    addEntry(relationship=3, mask=0xFF)
    addEntry(relationship=4, mask=0xFF)

    return len(payload)

class IpAdapterDnsSuffix(LittleEndianStructure):
    class ARCH32(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        Next: POINTER_32BIT
        String: WORD * 256
    class ARCH64(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        Next: POINTER_64BIT
        String: WORD * 256

class NetLuidLh(LittleEndianUnion):
    class ARCH32(LittleEndianUnion):
        class _INFO(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
            _fields_ = [
                ("Reserved", ctypes.c_uint64, 24),
                ("NetLuidIndex", ctypes.c_uint64, 24),
                ("IfType", ctypes.c_uint64, 16)
        ]

        _fields_ = [
            ("Value", ctypes.c_uint64),
            ("Info", _INFO)
        ]

    class ARCH64(LittleEndianUnion):
        class _INFO(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
            _fields_ = [
                ("Reserved", ctypes.c_uint64, 24),
                ("NetLuidIndex", ctypes.c_uint64, 24),
                ("IfType", ctypes.c_uint64, 16)
            ]

        _fields_ = [
            ("Value", ctypes.c_uint64),
            ("Info", _INFO)
        ]

class SocketAddress(LittleEndianStructure):
    class ARCH32(LittleEndianStructure):
        _fields_ = [
            ("lpSockAddr", PVOID_32BIT),
            ("iSockAddrLength", INT)
        ]
    class ARCH64(LittleEndianStructure):
        _fields_ = [
            ("lpSockAddr", PVOID_64BIT),
            ("iSockAddrLength", INT)
        ]

class IpAdapterUnicastAddress(LittleEndianStructure):

    class ARCH32(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        Length: ULONG
        Flags: DWORD
        Next: PVOID_32BIT  # Points to next IpAdapterUnicastAddress.ARCH32
        Address: SocketAddress.ARCH32
        PrefixOrigin: INT
        SuffixOrigin: INT
        DadState: INT
        ValidLifetime: ULONG
        PreferredLifetime: ULONG
        LeaseLifetime: ULONG
        OnLinkPrefixLength: ctypes.c_uint8

    class ARCH64(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        Length: ULONG
        Flags: DWORD
        Next: PVOID_64BIT  # Points to next IpAdapterUnicastAddress.ARCH64
        Address: SocketAddress.ARCH64
        PrefixOrigin: INT
        SuffixOrigin: INT
        DadState: INT
        ValidLifetime: ULONG
        PreferredLifetime: ULONG
        LeaseLifetime: ULONG
        OnLinkPrefixLength: ctypes.c_uint8

class IpAdapterFlagsUnion(LittleEndianStructure):
    class ARCH32(LittleEndianUnion, metaclass=UnionFieldsFromTypeHints):
        class _Bitfields(LittleEndianStructure):
            _fields_ = [
                ("DdnsEnabled", ULONG, 1),
                ("RegisterAdapterName", ULONG, 1),
                ("Dhcpv4Enabled", ULONG, 1),
                ("ReceiveOnly", ULONG, 1),
                ("NoMulticast", ULONG, 1),
                ("Ipv6OtherStatefulConfig", ULONG, 1),
                ("NetbiosOverTcpipEnabled", ULONG, 1),
                ("Ipv4Enabled", ULONG, 1),
                ("Ipv6Enabled", ULONG, 1),
                ("Ipv6ManageAddressConfig", ULONG, 1),
                ("Reserved", ULONG, 22)
            ]

        Flags: ULONG
        s: _Bitfields
        _anonymous_ = ("s",)

    class ARCH64(LittleEndianUnion, metaclass=UnionFieldsFromTypeHints):
        class _Bitfields(LittleEndianStructure):
            _fields_ = [
                ("DdnsEnabled", ULONG, 1),
                ("RegisterAdapterName", ULONG, 1),
                ("Dhcpv4Enabled", ULONG, 1),
                ("ReceiveOnly", ULONG, 1),
                ("NoMulticast", ULONG, 1),
                ("Ipv6OtherStatefulConfig", ULONG, 1),
                ("NetbiosOverTcpipEnabled", ULONG, 1),
                ("Ipv4Enabled", ULONG, 1),
                ("Ipv6Enabled", ULONG, 1),
                ("Ipv6ManageAddressConfig", ULONG, 1),
                ("Reserved", ULONG, 22)
            ]

        Flags: ULONG
        s: _Bitfields
        _anonymous_ = ("s",)

class IpAdapterAddressesAlignmentUnion(LittleEndianUnion):
    class _InternalStruct(LittleEndianStructure):
        _fields_ = [
            ("Length", ULONG),
            ("IfIndex", DWORD)
        ]
    _fields_ = [
        ("Alignment", ctypes.c_uint64),
        ("s", _InternalStruct)
    ]
    _anonymous_ = ("s",)

# IP_PREFIX_ORIGIN
IpPrefixOriginOther = 0
IpPrefixOriginManual = 1
IpPrefixOriginWellKnown = 2
IpPrefixOriginDhcp = 3
IpPrefixOriginRouterAdvertisement = 4
IpPrefixOriginUnchanged = 16

# IP_SUFFIX_ORIGIN
IpSuffixOriginOther = 0
IpSuffixOriginManual = 1
IpSuffixOriginWellKnown = 2
IpSuffixOriginDhcp = 3
IpSuffixOriginLinkLayerAddress = 4
IpSuffixOriginRandom = 5
IpSuffixOriginUnchanged = 16

# IP_DAD_STATE
IpDadStateInvalid = 0
IpDadStateTentative = 1
IpDadStateDuplicate = 2
IpDadStateDeprecated = 3
IpDadStatePreferred = 4


# ----------------------------------------------------------------------
# Supporting Structures (from ws2def.h)
# ----------------------------------------------------------------------

class SOCKET_ADDRESS(LittleEndianStructure):
    class ARCH32(LittleEndianStructure):
        _fields_ = [
            ("lpSockaddr", PVOID_32BIT),  # 4 bytes
            ("iSockaddrLength", INT),  # 4 bytes -> Total 8 bytes
        ]

    class ARCH64(LittleEndianStructure):
        _fields_ = [
            ("lpSockaddr", PVOID_64BIT),  # 8 bytes
            ("iSockaddrLength", INT),  # 4 bytes -> Auto-padded to 16 bytes by ctypes
        ]

LPSOCKET_ADDRESS = ctypes.POINTER(SOCKET_ADDRESS)


# ----------------------------------------------------------------------
# IP_ADAPTER_UNICAST_ADDRESS_LH
# ----------------------------------------------------------------------

class _UNICAST_UNION_STRUCT(LittleEndianStructure):
    _fields_ = [
        ("Length", ULONG),
        ("Flags", DWORD),
    ]

class _UNICAST_UNION(LittleEndianUnion):
    _anonymous_ = ("s",)
    _fields_ = [
        ("Alignment", ctypes.c_ulonglong),
        ("s", _UNICAST_UNION_STRUCT),
    ]

class IP_ADAPTER_UNICAST_ADDRESS_LH(LittleEndianStructure):
    pass

class IpAdapterUnicastAddressLh:
    class ARCH32(LittleEndianStructure):
        _fields_ = [
            ("Length", ctypes.c_uint32),
            ("Flags", ctypes.c_uint32),
            ("Next", ctypes.c_uint32),          # 32-bit pointer to next unicast struct
            ("Address", SocketAddress.ARCH32),
            ("PrefixOrigin", ctypes.c_int32),
            ("SuffixOrigin", ctypes.c_int32),
            ("DadState", ctypes.c_int32),
            ("ValidLifetime", ctypes.c_uint32),
            ("PreferredLifetime", ctypes.c_uint32),
            ("LeaseLifetime", ctypes.c_uint32),
            ("OnLinkPrefixLength", ctypes.c_uint8),
        ]

    class ARCH64(LittleEndianStructure):
        _fields_ = [
            ("Length", ctypes.c_uint32),
            ("Flags", ctypes.c_uint32),
            ("Next", ctypes.c_uint64),          # 64-bit pointer to next unicast struct
            ("Address", SocketAddress.ARCH64),
            ("PrefixOrigin", ctypes.c_int32),
            ("SuffixOrigin", ctypes.c_int32),
            ("DadState", ctypes.c_int32),
            ("ValidLifetime", ctypes.c_uint32),
            ("PreferredLifetime", ctypes.c_uint32),
            ("LeaseLifetime", ctypes.c_uint32),
            ("OnLinkPrefixLength", ctypes.c_uint8),
        ]

PIP_ADAPTER_UNICAST_ADDRESS_LH = ctypes.POINTER(IP_ADAPTER_UNICAST_ADDRESS_LH)

IP_ADAPTER_UNICAST_ADDRESS_LH._anonymous_ = ("u",)
IP_ADAPTER_UNICAST_ADDRESS_LH._fields_ = [
    ("u", _UNICAST_UNION),
    ("Next", PIP_ADAPTER_UNICAST_ADDRESS_LH),
    ("Address", SOCKET_ADDRESS),
    ("PrefixOrigin", ctypes.c_int),      # IP_PREFIX_ORIGIN
    ("SuffixOrigin", ctypes.c_int),      # IP_SUFFIX_ORIGIN
    ("DadState", ctypes.c_int),          # IP_DAD_STATE
    ("ValidLifetime", ULONG),
    ("PreferredLifetime", ULONG),
    ("LeaseLifetime", ULONG),
    ("OnLinkPrefixLength", ctypes.c_uint8),
]

# Alias for general use (Vista+)
#IpAdapterUnicastAddressLh = IP_ADAPTER_UNICAST_ADDRESS_LH


# ----------------------------------------------------------------------
# IP_ADAPTER_DNS_SERVER_ADDRESS_LH
# ----------------------------------------------------------------------

class _DNS_SERVER_UNION_STRUCT(LittleEndianStructure):
    _fields_ = [
        ("Length", ULONG),
        ("Reserved", DWORD),
    ]

class _DNS_SERVER_UNION(LittleEndianUnion):
    _anonymous_ = ("s",)
    _fields_ = [
        ("Alignment", ctypes.c_ulonglong),
        ("s", _DNS_SERVER_UNION_STRUCT),
    ]

class IP_ADAPTER_DNS_SERVER_ADDRESS_LH(LittleEndianStructure):
    pass

class IpAdapterDnsServerAddressLh:
    class ARCH32(LittleEndianStructure):
        _fields_ = [
            ("Length", ctypes.c_uint32),
            ("Reserved", ctypes.c_uint32),
            ("Next", ctypes.c_uint32),          # 32-bit pointer to next DNS struct
            ("Address", SocketAddress.ARCH32),
        ]

    class ARCH64(LittleEndianStructure):
        _fields_ = [
            ("Length", ctypes.c_uint32),
            ("Reserved", ctypes.c_uint32),
            ("Next", ctypes.c_uint64),          # 64-bit pointer to next DNS struct
            ("Address", SocketAddress.ARCH64),
        ]

PIP_ADAPTER_DNS_SERVER_ADDRESS_LH = ctypes.POINTER(IP_ADAPTER_DNS_SERVER_ADDRESS_LH)

IP_ADAPTER_DNS_SERVER_ADDRESS_LH._anonymous_ = ("u",)
IP_ADAPTER_DNS_SERVER_ADDRESS_LH._fields_ = [
    ("u", _DNS_SERVER_UNION),
    ("Next", PIP_ADAPTER_DNS_SERVER_ADDRESS_LH),
    ("Address", SOCKET_ADDRESS),
]

# Alias for general use (Vista+)
#IpAdapterDnsServerAddressLh = IP_ADAPTER_DNS_SERVER_ADDRESS_LH

class IpAdapterMulticastAddressLh:
    class ARCH32(LittleEndianStructure):
        _fields_ = [
            ("Length", ctypes.c_uint32),
            ("Flags", ctypes.c_uint32),
            ("Next", ctypes.c_uint32),          # 32-bit pointer to next multicast struct
            ("Address", SocketAddress.ARCH32),
        ]

    class ARCH64(LittleEndianStructure):
        _fields_ = [
            ("Length", ctypes.c_uint32),
            ("Flags", ctypes.c_uint32),
            ("Next", ctypes.c_uint64),          # 64-bit pointer to next multicast struct
            ("Address", SocketAddress.ARCH64),
        ]

class IpAdapterAddressesLh(LittleEndianStructure):
    class ARCH32(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        AlignmentUnion: IpAdapterAddressesAlignmentUnion
        Next: PVOID_32BIT
        AdapterName: PCHAR_32BIT
        FirstUnicastAddress: PVOID_32BIT
        FirstAnycastAddress: PVOID_32BIT
        FirstMulticastAddress: PVOID_32BIT
        FirstDnsServerAddress: PVOID_32BIT
        DnsSuffix: LPWSTR_32BIT
        Description: LPWSTR_32BIT
        FriendlyName: LPWSTR_32BIT
        PhysicalAddress: ctypes.c_ubyte * 8  # MAX_ADAPTER_ADDRESS_LENGTH
        PhysicalAddressLength: DWORD
        Flags: IpAdapterFlagsUnion.ARCH32
        Mtu: ULONG
        IfType: DWORD
        OperStatus: INT
        Ipv6IfIndex: DWORD
        ZoneIndices: DWORD * 16
        FirstPrefix: PVOID_32BIT
        TransmitLinkSpeed: ctypes.c_uint64
        ReceiveLinkSpeed: ctypes.c_uint64
        FirstWinsServerAddress: PVOID_32BIT
        FirstGatewayAddress: PVOID_32BIT
        Ipv4Metric: ULONG
        Ipv6Metric: ULONG
        Luid: NetLuidLh.ARCH32
        Dhcpv4Server: SocketAddress.ARCH32
        CompartmentId: ctypes.c_uint32
        NetworkGuid: ctypes.c_byte * 16
        ConnectionType: INT
        TunnelType: INT
        Dhcpv6Server: SocketAddress.ARCH32
        Dhcpv6ClientDuid: ctypes.c_byte * 130  # MAX_DHCPv6_DUID_LENGTH
        Dhcpv6ClientDuidLength: ULONG
        Dhcpv6Iaid: ULONG
        FirstDnsSuffix: POINTER_32BIT  # Directly follows Dhcpv6Iaid at offset 368

        _anonymous_ = ("AlignmentUnion",)

    class ARCH64(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        AlignmentUnion: IpAdapterAddressesAlignmentUnion
        Next: PVOID_64BIT
        AdapterName: PCHAR_64BIT
        FirstUnicastAddress: PVOID_64BIT
        FirstAnycastAddress: PVOID_64BIT
        FirstMulticastAddress: PVOID_64BIT
        FirstDnsServerAddress: PVOID_64BIT
        DnsSuffix: LPWSTR_64BIT
        Description: LPWSTR_64BIT
        FriendlyName: LPWSTR_64BIT
        PhysicalAddress: ctypes.c_ubyte * 8
        PhysicalAddressLength: DWORD
        Flags: IpAdapterFlagsUnion.ARCH64
        Mtu: ULONG
        IfType: DWORD
        OperStatus: INT
        Ipv6IfIndex: DWORD
        ZoneIndices: DWORD * 16
        FirstPrefix: PVOID_64BIT
        TransmitLinkSpeed: ctypes.c_uint64
        ReceiveLinkSpeed: ctypes.c_uint64
        FirstWinsServerAddress: PVOID_64BIT
        FirstGatewayAddress: PVOID_64BIT
        Ipv4Metric: ULONG
        Ipv6Metric: ULONG
        Luid: NetLuidLh.ARCH64
        Dhcpv4Server: SocketAddress.ARCH64
        CompartmentId: ctypes.c_uint32
        NetworkGuid: ctypes.c_byte * 16
        ConnectionType: INT
        TunnelType: INT
        Dhcpv6Server: SocketAddress.ARCH64
        Dhcpv6ClientDuid: ctypes.c_byte * 130
        Dhcpv6ClientDuidLength: ULONG
        Dhcpv6Iaid: ULONG
        FirstDnsSuffix: POINTER_64BIT

        _anonymous_ = ("AlignmentUnion",)


def createAdapters(uc: Uc, address: int, em: EMU, conr, family=0, flags=0, configs=None):
    if em.arch == 32:
        structCls = IpAdapterAddressesLh.ARCH32
        unicastCls = IpAdapterUnicastAddressLh.ARCH32
        dnsServerCls = IpAdapterDnsServerAddressLh.ARCH32
        multicastCls = IpAdapterMulticastAddressLh.ARCH32
    else:
        structCls = IpAdapterAddressesLh.ARCH64
        unicastCls = IpAdapterUnicastAddressLh.ARCH64
        dnsServerCls = IpAdapterDnsServerAddressLh.ARCH64
        multicastCls = IpAdapterMulticastAddressLh.ARCH64

    from .emuSubsystems import NetworkResources
    configs = NetworkResources(em).adapterProfiles(family, flags) if configs is None else configs

    numAdapters = len(configs)
    structSize = ctypes.sizeof(structCls)

    adapterAddresses = [address + (i * structSize) for i in range(numAdapters)]
    heapStart = address + (numAdapters * structSize)
    heap = EmulatorHeap(uc, heapStart)

    for i, config in enumerate(configs):
        adapter = structCls()

        # 1. Size & Interface Indexing
        adapter.Length = structSize
        adapter.IfIndex = i + 1

        # Link to next adapter structure or 0 (NULL)
        adapter.Next = adapterAddresses[i + 1] if (i + 1) < numAdapters else 0

        # 2. String Heap Allocations (Ensuring non-empty ANSI GUID string pointer)
        adapterName = config.get('name', f'{{00000000-0000-0000-0000-00000000000{i+1}}}')
        adapter.AdapterName = heap.write_ansi(adapterName) if adapterName else 0
        adapter.FriendlyName = 0 if flags & 32 else heap.write_unicode(config.get('friendly', ''))
        adapter.Description = heap.write_unicode(config.get('desc', ''))

        # Set DnsSuffix LPWSTR string pointer if suffixes exist
        dnsSuffixes = config.get('dnsSuffixes', [])
        if dnsSuffixes:
            adapter.DnsSuffix = heap.write_unicode(dnsSuffixes[0])
            adapter.FirstDnsSuffix = createDnsSuffixList(uc, em, dnsSuffixes, heap)
        else:
            adapter.DnsSuffix = 0
            adapter.FirstDnsSuffix = 0

        # 3. MAC / Physical Address Handling
        ifType = config.get('type', 6)
        mac = config.get('mac', [])
        if ifType == 24 or not mac or all(b == 0 for b in mac):
            adapter.PhysicalAddressLength = 0
        else:
            macLen = min(len(mac), 8)
            for j in range(macLen):
                adapter.PhysicalAddress[j] = mac[j]
            adapter.PhysicalAddressLength = macLen

        # 4. Flags Field (IP_ADAPTER_DHCP_ENABLED=0x04, IPV4_ENABLED=0x80, IPV6_ENABLED=0x100)
        flagsVal = 0x80 | 0x100
        if config.get('dhcpEnabled', adapter.PhysicalAddressLength > 0):
            flagsVal |= 0x04

        if hasattr(adapter.Flags, 'Flags'):
            adapter.Flags.Flags = flagsVal
        else:
            adapter.Flags = flagsVal

        # 5. Operational Status & Metrics
        adapter.Mtu = 1500
        adapter.OperStatus = 1  # IfOperStatusUp
        adapter.IfType = ifType
        adapter.Ipv6IfIndex = i + 1

        # Construct realistic NET_LUID
        luidVal = ((ifType & 0xFFFF) << 48) | ((i + 1) & 0xFFFFFFFF)
        if hasattr(adapter.Luid, 'Value'):
            adapter.Luid.Value = luidVal
        else:
            adapter.Luid = luidVal

        adapter.TransmitLinkSpeed = 1000000000
        adapter.ReceiveLinkSpeed = 1000000000
        adapter.Ipv4Metric = 25
        adapter.Ipv6Metric = 25
        adapter.CompartmentId = 1
        adapter.ConnectionType = 1
        adapter.TunnelType = 0

        # 6. Child Linked Lists
        unicastIps = config.get('unicastIps', [])
        adapter.FirstUnicastAddress = createUnicastAddressList(uc, em, unicastIps, heap, unicastCls)

        multicastIps = config.get('multicastIps', ['224.0.0.1', 'ff02::1'])
        adapter.FirstMulticastAddress = createMulticastAddressList(uc, em, multicastIps, heap, multicastCls)

        dnsServers = config.get('dnsServers', [])
        adapter.FirstDnsServerAddress = createDnsServerList(uc, em, dnsServers, heap, dnsServerCls)

        adapter.FirstAnycastAddress = 0
        adapter.FirstPrefix = 0
        adapter.FirstWinsServerAddress = 0
        adapter.FirstGatewayAddress = 0

        # Write struct bytes into emulated adapter array memory
        adapterBytes = ctypes.string_at(ctypes.addressof(adapter), structSize)
        uc.mem_write(adapterAddresses[i], adapterBytes)

    return address

def createMulticastAddressList(uc, em, ipList, heap, multicastCls):
    if not ipList:
        return 0
    structSize = C.sizeof(multicastCls)
    nodeAddresses = [heap.alloc(structSize) for ip in ipList]
    for index, host in enumerate(ipList):
        node = multicastCls()
        if hasattr(node, "Length"):
            node.Length = structSize
        node.Flags = 0
        node.Next = nodeAddresses[index + 1] if index + 1 < len(nodeAddresses) else 0
        address = makeSockaddr(host)
        node.Address.lpSockAddr = heap.write_bytes(bytes(address))
        node.Address.iSockAddrLength = C.sizeof(address)
        uc.mem_write(nodeAddresses[index], bytes(node))
    return nodeAddresses[0]


def createUnicastAddressList(uc, em, ips, heap, unicastCls):
    nextPointer = 0
    for host in reversed(ips):
        node = unicastCls()
        node.Length = C.sizeof(unicastCls)
        node.Flags = 1
        node.Next = nextPointer
        address = makeSockaddr(host)
        node.Address.lpSockAddr = heap.write_bytes(bytes(address))
        node.Address.iSockAddrLength = C.sizeof(address)
        node.PrefixOrigin = 3
        node.SuffixOrigin = 3
        node.DadState = 4
        node.ValidLifetime = 0xFFFFFFFF
        node.PreferredLifetime = 0xFFFFFFFF
        node.LeaseLifetime = 0xFFFFFFFF
        node.OnLinkPrefixLength = 24 if isinstance(address, SOCKADDR_IN) else 64
        nextPointer = heap.write_struct(node)
    return nextPointer

def createMulticastAddressListOld(uc, em, ipList, heap, multicastCls):
    """
    Constructs a linked list of IP_ADAPTER_MULTICAST_ADDRESS structures in emulator memory.
    """
    if not ipList:
        return 0

    structSize = ctypes.sizeof(multicastCls)
    nodeAddresses = [heap.alloc(structSize) for _ in ipList]

    for i, ip_str in enumerate(ipList):
        node = multicastCls()

        if hasattr(node, 'Length'):
            node.Length = structSize

        node.Flags = 0
        node.Next = nodeAddresses[i + 1] if (i + 1) < len(ipList) else 0

        # Construct raw Winsock SOCKADDR bytes based on IP version
        ip = ipaddress.ip_address(ip_str)
        if ip.version == 4:
            # AF_INET = 2 (Windows)
            # Layout: sin_family (2B), sin_port (2B), sin_addr (4B), sin_zero (8B)
            sockaddr_bytes = struct.pack('<HH4s8s', 2, 0, ip.packed, b'\x00' * 8)
            sockaddr_len = 16
        else:
            # AF_INET6 = 23 (Windows)
            # Layout: sin6_family (2B), sin6_port (2B), sin6_flowinfo (4B), sin6_addr (16B), sin6_scope_id (4B)
            sockaddr_bytes = struct.pack('<HHI', 23, 0, 0) + ip.packed + struct.pack('<I', 0)
            sockaddr_len = 28

        # Allocate and write sockaddr buffer using existing EmulatorHeap.write_bytes
        sockaddr_ptr = heap.write_bytes(sockaddr_bytes)

        node.Address.lpSockAddr = sockaddr_ptr
        node.Address.iSockAddrLength = sockaddr_len

        # Write struct bytes into emulator memory
        nodeBytes = ctypes.string_at(ctypes.addressof(node), structSize)
        uc.mem_write(nodeAddresses[i], nodeBytes)

    return nodeAddresses[0]

def createUnicastAddressListOld(uc: Uc, em: EMU, ips, heap, unicastCls):
    nextPointer = 0
    for ip_str in reversed(ips):
        structObj = unicastCls()
        structObj.Length = ctypes.sizeof(unicastCls)
        structObj.Flags = (
            0x01  # IP_ADAPTER_ADDRESS_DNS_ELIGIBLE (or 0 if non-DNS eligible)
        )
        structObj.Next = nextPointer

        # Format SOCKADDR buffer for IPv4 vs IPv6
        if ":" in ip_str:  # IPv6 (SOCKADDR_IN6)
            sockaddrBytes = struct.pack(
                "<HHI16sI",
                socket.AF_INET6,  # 23
                0,  # sin6_port
                0,  # sin6_flowinfo
                socket.inet_pton(socket.AF_INET6, ip_str),  # sin6_addr
                0,  # sin6_scope_id
            )
            sockaddrLen = 28
            prefixLen = 64
        else:  # IPv4 (SOCKADDR_IN)
            sockaddrBytes = struct.pack(
                "<HH4s8s",
                socket.AF_INET,  # 2
                0,  # sin_port
                socket.inet_aton(ip_str),  # sin_addr
                b"\x00" * 8,  # sin_zero
            )
            sockaddrLen = 16
            prefixLen = 24

        sockaddrPtr = heap.write_bytes(sockaddrBytes)
        structObj.Address.lpSockAddr = sockaddrPtr
        structObj.Address.iSockAddrLength = sockaddrLen

        # Population of missing origin enums (NL_PREFIX_ORIGIN and NL_SUFFIX_ORIGIN)
        # 1 = Manual, 3 = Dhcp, 4 = RouterAdvertisement
        structObj.PrefixOrigin = 3  # IpPrefixOriginDhcp
        structObj.SuffixOrigin = 3  # IpSuffixOriginDhcp

        # Valid active address parameters
        structObj.DadState = 4  # IpDadStatePreferred
        structObj.ValidLifetime = 0xFFFFFFFF  # INFINITE
        structObj.PreferredLifetime = 0xFFFFFFFF  # INFINITE
        structObj.LeaseLifetime = 0xFFFFFFFF  # INFINITE
        structObj.OnLinkPrefixLength = prefixLen

        nextPointer = heap.write_struct(structObj)
    return nextPointer


def createDnsServerList(uc: Uc, em: EMU, ips, heap, dnsServerCls):
    nextPointer = 0
    for ip_str in reversed(ips):
        structObj = dnsServerCls()
        structObj.Length = ctypes.sizeof(dnsServerCls)
        structObj.Next = nextPointer

        if ':' in ip_str:  # IPv6
            sockaddrBytes = bytes(makeSockaddr(ip_str))
            sockaddrLen = 28
        else:  # IPv4
            sockaddrBytes = bytes(makeSockaddr(ip_str))
            sockaddrLen = 16

        sockaddrPtr = heap.write_bytes(sockaddrBytes)
        structObj.Address.lpSockAddr = sockaddrPtr
        structObj.Address.iSockAddrLength = sockaddrLen

        nextPointer = heap.write_struct(structObj)
    return nextPointer

def createDnsSuffixList(uc: Uc, em: EMU, suffixes, heap):
    nextPointer = 0
    if em.arch == 32:
        suffixCls = IpAdapterDnsSuffix.ARCH32
    else:
        suffixCls = IpAdapterDnsSuffix.ARCH64

    for suffix in reversed(suffixes):
        structObj = suffixCls()
        structObj.Next = nextPointer
        # Write unicode string to heap and store the memory address pointer
        encoded = suffix.encode('utf-16-le')[:510]
        if encoded and 0xD800 <= int.from_bytes(encoded[-2:], 'little') <= 0xDBFF:
            encoded = encoded[:-2]
        structObj.String = (WORD * 256).from_buffer_copy(encoded.ljust(512, b'\0'))

        nextPointer = heap.write_struct(structObj)
    return nextPointer

class EmulatorHeap:
    def __init__(self, uc, base_address):
        self.uc = uc
        self.current_ptr = base_address

    def alloc(self, size, align=8):
        # Align the pointer
        padding = (align - (self.current_ptr % align)) % align
        self.current_ptr += padding

        addr = self.current_ptr
        self.current_ptr += size
        return addr

    def write_ansi(self, string):
        addr = self.alloc(len(string) + 1)
        self.uc.mem_write(addr, string.encode('ascii') + b'\x00')
        return addr

    def write_unicode(self, string, align=2):
        data = string.encode('utf-16-le') + b'\x00\x00'
        addr = self.alloc(len(data), align)
        self.uc.mem_write(addr, data)
        return addr

    def write_struct(self, struct_obj):
        raw_bytes = bytes(struct_obj)
        addr = self.alloc(len(raw_bytes), align=8)
        self.uc.mem_write(addr, raw_bytes)
        return addr

    def write_bytes(self, data: bytes, align: int = 8) -> int:
        """
        Writes raw bytes into the emulator's heap memory and returns the allocated pointer.
        Automatically aligns the heap pointer to maintain memory alignment standards.
        """
        if not isinstance(data, bytes):
            data = bytes(data)

        addr = self.current_ptr
        self.uc.mem_write(addr, data)

        # Advance heap pointer with alignment (default 8 bytes)
        size = len(data)
        aligned_size = (size + (align - 1)) & ~(align - 1)
        self.current_ptr += aligned_size

        return addr


class IpAdapterAddresses:

    class ARCH32(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        pass
    class ARCH64(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        pass


class SystemBasicInformation:
    class ARCH32(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        reserved: ULONG
        timerResolution: ULONG
        pageSize: ULONG
        numberOfPhysicalPages: ULONG
        lowestPhysicalPageNumber: ULONG
        highestPhysicalPageNumber: ULONG
        allocationGranularity: ULONG
        minimumUserModeAddress: ULONG_PTR_32BIT
        maximumUserModeAddress: ULONG_PTR_32BIT
        activeProcessorsAffinityMask: ULONG_PTR_32BIT
        numberOfProcessors: UCHAR                      # 1-byte integer (CCHAR)

    class ARCH64(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        reserved: ULONG
        timerResolution: ULONG
        pageSize: ULONG
        numberOfPhysicalPages: ULONG
        lowestPhysicalPageNumber: ULONG
        highestPhysicalPageNumber: ULONG
        allocationGranularity: ULONG
        minimumUserModeAddress: ULONG_PTR_64BIT
        maximumUserModeAddress: ULONG_PTR_64BIT
        activeProcessorsAffinityMask: ULONG_PTR_64BIT
        numberOfProcessors: UCHAR


class SystemKernelDebuggerInformation:
    class ARCH32(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        KernelDebuggerEnabled : UCHAR   # 1-byte BOOLEAN
        KernelDebuggerNotPresent : UCHAR

    class ARCH64(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        KernelDebuggerEnabled : UCHAR
        KernelDebuggerNotPresent : UCHAR

class SystemCodeIntegrityInformation(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
    Length : ctypes.c_uint32
    CodeIntegrityOptions : ctypes.c_uint32

class SystemProcessInformation:
    class ARCH32(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        nextEntryOffset : ULONG
        numberOfThreads : ULONG
        readTransferCount : LARGE_INTEGER
        spareLi1 : LARGE_INTEGER
        workingSetPrivateSize : LARGE_INTEGER
        writeTransferCount : LARGE_INTEGER
        spareLi2 : LARGE_INTEGER
        hardFaultCount : ULONG
        numberOfThreadsHighWatermark : ULONG
        otherTransferCount : LARGE_INTEGER
        spareLi3 : LARGE_INTEGER
        cycleTime : ULONGLONG
        createTime : LARGE_INTEGER
        userTime : LARGE_INTEGER
        kernelTime : LARGE_INTEGER
        imageName : UNICODE_STRING32
        basePriority : LONG
        uniqueProcessId: PVOID_32BIT
        inheritedFromUniqueProcessId : PVOID_32BIT
        readOperationCount : ULONG
        spareUl1 : ULONG
        handleCount : ULONG
        writeOperationCount : ULONG
        spareUl2 : ULONG
        sessionId : ULONG
        otherOperationCount : ULONG
        spareUl3 : ULONG
        uniqueProcessKey : ULONG_PTR_32BIT
        peakVirtualSize : ULONG_PTR_32BIT
        virtualSize : ULONG_PTR_32BIT
        pageFaultCount : ULONG
        peakWorkingSetSize : ULONG_PTR_32BIT
        workingSetSize : ULONG_PTR_32BIT
        quotaPeakPagedPoolUsage : ULONG_PTR_32BIT
        quotaPagedPoolUsage : ULONG_PTR_32BIT
        quotaPeakNonPagedPoolUsage : ULONG_PTR_32BIT
        quotaNonPagedPoolUsage : ULONG_PTR_32BIT
        pagefileUsage : ULONG_PTR_32BIT
        peakPagefileUsage : ULONG_PTR_32BIT
        privatePageCount : ULONG_PTR_32BIT
        readOperationCountLI : LARGE_INTEGER
        writeOperationCountLI : LARGE_INTEGER
        otherOperationCountLI : LARGE_INTEGER
        readTransferCountLI : LARGE_INTEGER
        writeTransferCountLI : LARGE_INTEGER
        otherTransferCountLI : LARGE_INTEGER

    class ARCH64(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        nextEntryOffset : ULONG
        numberOfThreads : ULONG
        spareLi1 : LARGE_INTEGER
        workingSetPrivateSize : LARGE_INTEGER
        spareLi2 : LARGE_INTEGER
        hardFaultCount : ULONG
        # CONTINUE

class SystemTimeOfDayInformation:
    class ARCH32(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        bootTime : ctypes.c_uint64
        currentTime : ctypes.c_uint64
        timeZoneBias : ctypes.c_uint64
        timeZoneId : ctypes.c_uint32
        reserved : ctypes.c_uint32
        bootTimeBias : ctypes.c_uint64
        sleepTimeBias : ctypes.c_uint64

    class ARCH64(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        bootTime : ctypes.c_uint64
        currentTime : ctypes.c_uint64
        timeZoneBias : ctypes.c_uint64
        timeZoneId : ctypes.c_uint32
        reserved : ctypes.c_uint32
        bootTimeBias : ctypes.c_uint64
        sleepTimeBias : ctypes.c_uint64


def datetime_to_filetime(dt):
    # This function takes time formatted like the output of datetime.now(timezone.utc) and makes it Windows filetime
    # Windows epoch starts Jan 1, 1601.
    # Python epoch is Jan 1, 1970.
    # The difference is 11,644,473,600 seconds.
    EPOCH_AS_FILETIME = 116444736000000000
    HUNDRED_NS_INTERVALS = 10000000

    return int(dt.timestamp() * HUNDRED_NS_INTERVALS) + EPOCH_AS_FILETIME

class SystemBigPoolEntry:
    class ARCH32(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        virtualAddress : PVOID_32BIT
        sizeInBytes : SIZE_T_32BIT
        tag : CHAR * 4
        nonPaged : BOOL
    class ARCH64(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        virtualAddress : PVOID_64BIT
        sizeInBytes : SIZE_T_64BIT
        tag : CHAR * 4
        nonPaged : BOOL
# SystemBigPool needs more work. Commented it out for now to work on GetAdaptersAddresses
# class SystemBigPoolInformation:
#     class ARCH32(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
#         count : ULONG
#         allocatedInfo : SystemBigPoolEntry
#     class ARCH64(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
#         count : ULONG
#         allocatedInfo : SystemBigPoolEntry
#
#         def __init__(self):
#             self.count = 0
#             self.allocatedInfo = []
#         def addEntry(self, virtualAddress, sizeInBytes, tag, nonPaged):
#             self.count += 1
#             self.allocatedInfo = []


def get_QUERYSYSTEMINFORMATION(systemClass, systemInfoLength, em):
    status = 0x00000000
    requiredLength = 0
    payload = b''




    if systemClass == 0:
        if em.arch == 32:
            info = SystemBasicInformation.ARCH32()


            info.reserved = 0
            info.timerResolution = 156250
            info.pageSize = 0x1000
            info.numberOfPhysicalPages = min(0xFFFFFFFF, int(emuSimVals.RAM) // 4096)
            info.lowestPhysicalPageNumber = 0x10
            info.highestPhysicalPageNumber = info.numberOfPhysicalPages - 1
            info.allocationGranularity = 0x10000
            info.minimumUserModeAddress = 0x10000
            info.maximumUserModeAddress = 0x7FFEFFFF
            info.activeProcessorsAffinityMask = (1 << min(em.arch, max(1, int(emuSimVals.logicalProcessorCount)))) - 1
            info.numberOfProcessors = min(em.arch, max(1, int(emuSimVals.logicalProcessorCount)))

        elif em.arch == 64:
            info = SystemBasicInformation.ARCH64()


            info.reserved = 0
            info.timerResolution = 156250
            info.pageSize = 0x1000
            info.numberOfPhysicalPages = min(0xFFFFFFFF, int(emuSimVals.RAM) // 4096)
            info.lowestPhysicalPageNumber = 0x10
            info.highestPhysicalPageNumber = info.numberOfPhysicalPages - 1
            info.allocationGranularity = 0x10000
            info.minimumUserModeAddress = 0x10000
            info.maximumUserModeAddress = 0x7FFFFFEFFFFF
            info.activeProcessorsAffinityMask = (1 << min(em.arch, max(1, int(emuSimVals.logicalProcessorCount)))) - 1
            info.numberOfProcessors = min(em.arch, max(1, int(emuSimVals.logicalProcessorCount)))

        requiredLength = sizeof(info)
        payload = bytes(info)




    elif systemClass == 0x23:
        if em.arch == 32:
            info = SystemKernelDebuggerInformation.ARCH32()
        elif em.arch == 64:
            info = SystemKernelDebuggerInformation.ARCH64()


        info.KernelDebuggerEnabled = int(bool(emuSimVals.kernelDebuggerPresent))
        info.KernelDebuggerNotPresent = int(not emuSimVals.kernelDebuggerPresent)

        requiredLength = sizeof(info)
        payload = bytes(info)







    elif systemClass == 0x03:
        if em.arch == 32:
            info = SystemTimeOfDayInformation.ARCH32()
        elif em.arch == 64:
            info = SystemTimeOfDayInformation.ARCH64()


        current_filetime = em.currentFileTime()


        uptime_intervals = em.currentTimeSinceBootNs() // 100
        boot_filetime = current_filetime - uptime_intervals

        info.bootTime = boot_filetime
        info.currentTime = current_filetime


        info.timeZoneBias = 300 * 60 * 10_000_000
        info.timeZoneId = 2

        info.reserved = 0
        info.bootTimeBias = 0
        info.sleepTimeBias = 12 * 60 * 10_000_000

        requiredLength = sizeof(info)
        payload = bytes(info)




    elif systemClass == 0x67:
        info = SystemCodeIntegrityInformation()

        info.Length = sizeof(info)


        info.CodeIntegrityOptions = 0x01

        requiredLength = sizeof(info)
        payload = bytes(info)




    else:
        status = 0xC0000003




    if systemInfoLength < requiredLength:
        status = 0xC0000004
        payload = b''

    return status, requiredLength, payload


def get_QUERYSYSTEMINFORMATIONOld(systemClass, systemInfoLength, em):
    status = 0x00000000  # STATUS_SUCCESS
    requiredLength = 0
    payload = b''

    # -------------------------------------------------------------------------
    # 0x00: SystemBasicInformation
    # -------------------------------------------------------------------------
    if systemClass == 0:
        if em.arch == 32:
            info = SystemBasicInformation.ARCH32()

            # Populate fields based on a 3.5 GB workstation profile
            info.reserved = 0
            info.timerResolution = 156250
            info.pageSize = 0x1000
            info.numberOfPhysicalPages = 0xE0000  # 3.5 GB
            info.lowestPhysicalPageNumber = 0x10
            info.highestPhysicalPageNumber = 0xDFFFF
            info.allocationGranularity = 0x10000
            info.minimumUserModeAddress = 0x10000
            info.maximumUserModeAddress = 0x7FFEFFFF
            info.activeProcessorsAffinityMask = 0xFF  # 8 Cores
            info.numberOfProcessors = 8

        elif em.arch == 64:
            info = SystemBasicInformation.ARCH64()

            # You can safely provide 16 GB+ for the 64-bit profile
            info.reserved = 0
            info.timerResolution = 156250
            info.pageSize = 0x1000
            info.numberOfPhysicalPages = 0x400000  # 16 GB
            info.lowestPhysicalPageNumber = 0x10
            info.highestPhysicalPageNumber = 0x3FFFFF
            info.allocationGranularity = 0x10000
            info.minimumUserModeAddress = 0x10000
            info.maximumUserModeAddress = 0x7FFFFFEFFFFF
            info.activeProcessorsAffinityMask = 0xFF
            info.numberOfProcessors = 8

        requiredLength = sizeof(info)
        payload = bytes(info)

    # -------------------------------------------------------------------------
    # 0x23: SystemKernelDebuggerInformation
    # -------------------------------------------------------------------------
    elif systemClass == 0x23:
        if em.arch == 32:
            info = SystemKernelDebuggerInformation.ARCH32()
        elif em.arch == 64:
            info = SystemKernelDebuggerInformation.ARCH64()

        # Highly realistic, stealthy workstation profile
        info.KernelDebuggerEnabled = 0  # False
        info.KernelDebuggerNotPresent = 1  # True

        requiredLength = sizeof(info)
        payload = bytes(info)

        # -------------------------------------------------------------------------
        # 0x03: SystemTimeOfDayInformation
        # -------------------------------------------------------------------------
        # -------------------------------------------------------------------------
        # 0x03: SystemTimeOfDayInformation
        # -------------------------------------------------------------------------
    elif systemClass == 0x03:
        if em.arch == 32:
            info = SystemTimeOfDayInformation.ARCH32()
        elif em.arch == 64:
            info = SystemTimeOfDayInformation.ARCH64()

        # Current time as absolute FILETIME
        current_filetime = em.currentFileTime()

        # Calculate absolute boot time by subtracting relative uptime from current time
        uptime_intervals = em.boot_offset_ns // 100
        boot_filetime = current_filetime - uptime_intervals

        info.bootTime = boot_filetime  # Absolute boot timestamp
        info.currentTime = current_filetime  # Absolute current timestamp

        # TimeZoneBias: 300 minutes for CDT (UTC-5)
        info.timeZoneBias = 300 * 60 * 10_000_000
        info.timeZoneId = 2  # Daylight savings active

        info.reserved = 0
        info.bootTimeBias = 0
        info.sleepTimeBias = 12 * 60 * 10_000_000

        requiredLength = sizeof(info)
        payload = bytes(info)

    # -------------------------------------------------------------------------
    # 0x67: SystemCodeIntegrityInformation
    # -------------------------------------------------------------------------
    elif systemClass == 0x67:
        info = SystemCodeIntegrityInformation()

        info.Length = sizeof(info)  # Must be 8

        # CODEINTEGRITY_OPTION_ENABLED = 0x01 (Realistic Production Workstation)
        info.CodeIntegrityOptions = 0x01

        requiredLength = sizeof(info)
        payload = bytes(info)

    # -------------------------------------------------------------------------
    # Unhandled / Unsupported Information Classes
    # -------------------------------------------------------------------------
    else:
        status = 0xC0000003  # STATUS_INVALID_INFO_CLASS

    # -------------------------------------------------------------------------
    # Length Validation (Matches the Windows Kernel exact behavior)
    # -------------------------------------------------------------------------
    if systemInfoLength < requiredLength:
        status = 0xC0000004  # STATUS_INFO_LENGTH_MISMATCH
        payload = b''  # Don't return partial payloads for these classes

    return status, requiredLength, payload

class PrinterStruct(LittleEndianStructure):
    _pack_ = 1
    _fields_ = [
        ("dmOrientation", ctypes.c_int16),
        ("dmPaperSize", ctypes.c_int16),
        ("dmPaperLength", ctypes.c_int16),
        ("dmPaperWidth", ctypes.c_int16),
        ("dmScale", ctypes.c_int16),
        ("dmCopies", ctypes.c_int16),
        ("dmDefaultSource", ctypes.c_int16),
        ("dmPrintQuality", ctypes.c_int16)
    ]

class POINTL(LittleEndianStructure):
    _pack_ = 1
    _fields_ = [("x", LONG), ("y", LONG)]

class DisplayStruct(LittleEndianStructure):
    _pack_ = 1
    _fields_ = [
        ("dmDisplayOrientation", DWORD),
        ("dmDisplayFixedOutput", DWORD)
    ]

class DevmodeUnion1(LittleEndianUnion):
    _pack_ = 1
    _fields_ = [
        ("printer", PrinterStruct),
        ("dmPosition", POINTL),
        ("display", DisplayStruct)
    ]

class DevmodeUnion2(LittleEndianUnion):
    _pack_ = 1
    _fields_ = [
        ("dmDisplayFlags", DWORD),
        ("dmNup", DWORD)
    ]

class DevModeA(LittleEndianStructure):
    _pack_ = 1
    _fields_ = [
        ("dmDeviceName", ctypes.c_char * 32),
        ("dmSpecVersion", WORD),
        ("dmDriverVersion", WORD),
        ("dmSize", WORD),
        ("dmDriverExtra", WORD),
        ("dmFields", DWORD),
        ("u1", DevmodeUnion1),
        ("dmColor", ctypes.c_int16),
        ("dmDuplex", ctypes.c_int16),
        ("dmYResolution", ctypes.c_int16),
        ("dmTTOption", ctypes.c_int16),
        ("dmCollate", ctypes.c_int16),
        ("dmFormName", ctypes.c_char * 32),
        ("dmLogPixels", WORD),
        ("dmBitsPerPel", DWORD),
        ("dmPelsWidth", DWORD),
        ("dmPelsHeight", DWORD),
        ("u2", DevmodeUnion2),
        ("dmDisplayFrequency", DWORD),
        ("dmICMMethod", DWORD),
        ("dmICMIntent", DWORD),
        ("dmMediaType", DWORD),
        ("dmDitherType", DWORD),
        ("dmReserved1", DWORD),
        ("dmReserved2", DWORD),
        ("dmPanningWidth", DWORD),
        ("dmPanningHeight", DWORD)
    ]


class DevModeW(LittleEndianStructure):
    _pack_ = 1
    _fields_ = [
        ("dmDeviceName", ctypes.c_wchar * 32),
        ("dmSpecVersion", WORD),
        ("dmDriverVersion", WORD),
        ("dmSize", WORD),
        ("dmDriverExtra", WORD),
        ("dmFields", DWORD),
        ("u1", DevmodeUnion1),
        ("dmColor", ctypes.c_int16),
        ("dmDuplex", ctypes.c_int16),
        ("dmYResolution", ctypes.c_int16),
        ("dmTTOption", ctypes.c_int16),
        ("dmCollate", ctypes.c_int16),
        ("dmFormName", ctypes.c_wchar * 32),
        ("dmLogPixels", WORD),
        ("dmBitsPerPel", DWORD),
        ("dmPelsWidth", DWORD),
        ("dmPelsHeight", DWORD),
        ("u2", DevmodeUnion2),
        ("dmDisplayFrequency", DWORD),
        ("dmICMMethod", DWORD),
        ("dmICMIntent", DWORD),
        ("dmMediaType", DWORD),
        ("dmDitherType", DWORD),
        ("dmReserved1", DWORD),
        ("dmReserved2", DWORD),
        ("dmPanningWidth", DWORD),
        ("dmPanningHeight", DWORD)
    ]
    # These structures should all be 220 bytes long on both 32 and 64 bit architectures
    # DevModeW may be different from 220 bytes since it uses WChar for the strings instead;
    # The byte array for DevModeA is 32 bytes long, while DevModeW is 64 bytes long

def get_DisplaySettingsA(uc: Uc, address: int, deviceName, em: EMU):

    devInfo = DevModeA()

    devInfo.dmSpecVersion = 0x0400
    devInfo.dmSize = sizeof(devInfo)
    devInfo.dmDriverExtra = 0
    devInfo.dmFields = 0x80000 | 0x100000 | 0x40000 | 0x400000 | 0x80

    devInfo.dmFormName = b"Letter"

    # Based on the iModeNum, make an instance of one out of three monitor options
    if deviceName == "DISPLAY2" :
        devInfo.dmDeviceName = b"DISPLAY2"
        devInfo.dmPelsWidth = 2560
        devInfo.dmPelsHeight = 1440
        devInfo.dmBitsPerPel = 24
        devInfo.dmDisplayFrequency = 60
        #devInfo.dmDisplayOrientation = 1
        devInfo.u1.display.dmDisplayOrientation = 1
    elif deviceName == "DISPLAY3":
        devInfo.dmDeviceName = b"DISPLAY3"
        devInfo.dmPelsWidth = 1280
        devInfo.dmPelsHeight = 720
        devInfo.dmBitsPerPel = 16
        devInfo.dmDisplayFrequency = 75
        devInfo.u1.display.dmDisplayOrientation = 0
        #devInfo.dmDisplayOrientation = 0
    else:
        devInfo.dmDeviceName = b"DISPLAY1"
        devInfo.dmPelsWidth = 1920
        devInfo.dmPelsHeight = 1080
        devInfo.dmBitsPerPel = 32
        devInfo.dmDisplayFrequency = 144
        devInfo.u1.display.dmDisplayOrientation = 0
            #dmDisplayOrientation = 0

    # OR for mask   #WIDTH      HEIGHT   BITSPER     FREQ      ORIENTATION
    #fieldsBitmask = 0x80000 | 0x100000 | 0x40000 |0x400000 | 0x80
    # Should be 0x5C0080
    #devInfo.dmFields = fieldsBitmask

    devInfo.u1.dmPosition.x = 0
    devInfo.u1.dmPosition.y = 0

    uc.mem_write(address, bytes(devInfo))

    return

def get_DisplaySettingsW(uc: Uc, address: int, deviceName, em: EMU):

    devInfo = DevModeW()

    devInfo.dmSpecVersion = 0x0400
    devInfo.dmSize = sizeof(devInfo)
    devInfo.dmDriverExtra = 0
    devInfo.dmFields = 0x80000 | 0x100000 | 0x40000 | 0x400000 | 0x80

    devInfo.dmFormName = "Letter"

    # Based on the iModeNum, make an instance of one out of three monitor options
    if deviceName == "DISPLAY2":
        devInfo.dmDeviceName = "DISPLAY2"
        devInfo.dmPelsWidth = 2560
        devInfo.dmPelsHeight = 1440
        devInfo.dmBitsPerPel = 24
        devInfo.dmDisplayFrequency = 60
        # devInfo.dmDisplayOrientation = 1
        devInfo.u1.display.dmDisplayOrientation = 1
    elif deviceName == "DISPLAY3":
        devInfo.dmDeviceName = "DISPLAY3"
        devInfo.dmPelsWidth = 1280
        devInfo.dmPelsHeight = 720
        devInfo.dmBitsPerPel = 16
        devInfo.dmDisplayFrequency = 75
        devInfo.u1.display.dmDisplayOrientation = 0
        # devInfo.dmDisplayOrientation = 0
    else:
        devInfo.dmDeviceName = "DISPLAY1"
        devInfo.dmPelsWidth = 1920
        devInfo.dmPelsHeight = 1080
        devInfo.dmBitsPerPel = 32
        devInfo.dmDisplayFrequency = 144
        devInfo.u1.display.dmDisplayOrientation = 0
        # dmDisplayOrientation = 0

    # OR for mask   #WIDTH      HEIGHT   BITSPER     FREQ      ORIENTATION
    # fieldsBitmask = 0x80000 | 0x100000 | 0x40000 |0x400000 | 0x80
    # Should be 0x5C0080
    # devInfo.dmFields = fieldsBitmask

    devInfo.u1.dmPosition.x = 0
    devInfo.u1.dmPosition.y = 0

    uc.mem_write(address, bytes(devInfo))
    return

    # Primary Monitor (User-Modified)
#     DEVMODE primary = {
#     .dmDeviceName = "DISPLAY1",  // or your actual display friendly name
#     .dmSize = sizeof(DEVMODE),
#     .dmPelsWidth = 1920,
#     .dmPelsHeight = 1080,
#     .dmBitsPerPel = 32,
#     .dmDisplayFrequency = 144,
#     .dmDisplayOrientation = DMDO_DEFAULT,
#     .dmFields = DM_PELSWIDTH | DM_PELSHEIGHT | DM_BITSPERPEL | DM_DISPLAYFREQUENCY | DM_DISPLAYORIENTATION
# };

# Secondary Monitor (Rotated)
# DEVMODE secondary = {
#     .dmDeviceName = "DISPLAY2",
#     .dmSize = sizeof(DEVMODE),
#     .dmPelsWidth = 2560,
#     .dmPelsHeight = 1440,
#     .dmBitsPerPel = 24,
#     .dmDisplayFrequency = 60,
#     .dmDisplayOrientation = DMDO_90,
#     .dmFields = DM_PELSWIDTH | DM_PELSHEIGHT | DM_BITSPERPEL | DM_DISPLAYFREQUENCY | DM_DISPLAYORIENTATION
# };

# Tertiary Monitor (Legacy Resolution)
# DEVMODE tertiary = {
#     .dmDeviceName = "DISPLAY3",
#     .dmSize = sizeof(DEVMODE),
#     .dmPelsWidth = 1280,
#     .dmPelsHeight = 720,
#     .dmBitsPerPel = 16,
#     .dmDisplayFrequency = 75,
#     .dmDisplayOrientation = DMDO_DEFAULT,
#     .dmFields = DM_PELSWIDTH | DM_PELSHEIGHT | DM_BITSPERPEL | DM_DISPLAYFREQUENCY | DM_DISPLAYORIENTATION
# };

class WNDCLASSA:

    class ARCH32(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        style: UINT
        #lpfnWndProc: WNDPROC
        cbClsExtra: INT
        cbWndExtra: INT
        #hInstance: HINSTANCE
        #hIcon: HICON
        #hCursor: HCURSOR
        #hbrBackground: HBRUSH
        #lpszMenuName: LPCSTR
        #lpszClassName: LPCSTR



def getMonitorInfo(uc: Uc, address: int, em: EMU, isWide: bool = False):
    try:
        sizeBytes = uc.mem_read(address, 4)
        appCbSize = int.from_bytes(sizeBytes, byteorder='little')
    except:
        appCbSize = 40
    if em.arch == 32:
        if isWide and appCbSize == 104:
            monitorInfo = MONITORINFOEXW.ARCH32().initialize()
        elif not isWide and appCbSize == 72:
            monitorInfo = MONITORINFOEXA.ARCH32().initialize()
        else:
            monitorInfo = MONITORINFO.ARCH32().initialize()
    elif em.arch == 64:
        if isWide and appCbSize == 104:
            monitorInfo = MONITORINFOEXW.ARCH64().initialize()
        elif not isWide and appCbSize == 72:
            monitorInfo = MONITORINFOEXA.ARCH64().initialize()
        else:
            monitorInfo = MONITORINFO.ARCH64().initialize()
    monitorInfo.writeToMemory(uc, address)


class RECT(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
    left: LONG
    top: LONG
    right: LONG
    bottom: LONG

    def __init__(self, l, t, r, b):
        super().__init__()
        self.left = LONG(l)
        self.top = LONG(t)
        self.right = LONG(r)
        self.bottom = LONG(b)


class MONITORINFO:
    class ARCH32(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        cbSize: DWORD
        rcMonitor: RECT
        rcWork: RECT
        dwFlags: DWORD

        def writeToMemory(self, uc: Uc, address: int):
            temp = bytes(self)
            uc.mem_write(address, bytes(self))

        def initialize(self):
            self.cbSize = 40                                    # The size of this struct
            self.rcMonitor = RECT(0, 0, 1920, 1080)             # Monitor's size as a rectangle
            self.rcWork = RECT(0, 0, 1920, 1040)    # The usable work area rectangle on the monitor
            self.dwFlags = 1    # MONITORINFOF_PRIMARY - value of 1 indicates this is the primary monitor
            return self

    class ARCH64(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        cbSize: DWORD
        rcMonitor: RECT
        rcWork: RECT
        dwFlags: DWORD

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))

        def initialize(self):
            self.cbSize = 40                                    # The size of this struct
            self.rcMonitor = RECT(0, 0, 1920, 1080)             # Monitor's size as a rectangle
            self.rcWork = RECT(0, 0, 1920, 1040)    # The usable work area rectangle on the monitor
            self.dwFlags = 1    # MONITORINFOF_PRIMARY - value of 1 indicates this is the primary monitor
            return self

class MONITORINFOEXA:
    class ARCH32(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        cbSize: DWORD
        rcMonitor: RECT
        rcWork: RECT
        dwFlags: DWORD
        szDevice: ctypes.c_char * 32

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))

        def initialize(self):
            self.cbSize = 72
            self.rcMonitor = RECT(0, 0, 1920, 1080)
            self.rcWork = RECT(0, 0, 1920, 1040)
            self.dwFlags = 1
            self.szDevice = b"\\\\.\\Display1"
            return self

    class ARCH64(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        cbSize: DWORD
        rcMonitor: RECT
        rcWork: RECT
        dwFlags: DWORD
        szDevice: ctypes.c_char * 32

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))

        def initialize(self):
            self.cbSize = 72
            self.rcMonitor = RECT(0, 0, 1920, 1080)
            self.rcWork = RECT(0, 0, 1920, 1040)
            self.dwFlags = 1
            self.szDevice = b"\\\\.\\Display1"
            return self


class MONITORINFOEXW:
    class ARCH32(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        cbSize: DWORD
        rcMonitor: RECT
        rcWork: RECT
        dwFlags: DWORD
        szDevice: ctypes.c_wchar * 32

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))

        def initialize(self):
            self.cbSize = 104
            self.rcMonitor = RECT(0, 0, 1920, 1080)
            self.rcWork = RECT(0, 0, 1920, 1040)
            self.dwFlags = 1
            self.szDevice = "\\\\.\\Display1"
            return self

    class ARCH64(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        cbSize: DWORD
        rcMonitor: RECT
        rcWork: RECT
        dwFlags: DWORD
        szDevice: ctypes.c_wchar * 32

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))

        def initialize(self):
            self.cbSize = 104
            self.rcMonitor = RECT(0, 0, 1920, 1080)
            self.rcWork = RECT(0, 0, 1920, 1040)
            self.dwFlags = 1
            self.szDevice = "\\\\.\\Display1"
            return self





class WNDCLASSA:

    class ARCH32(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        style: UINT
        #lpfnWndProc: WNDPROC
        cbClsExtra: INT
        cbWndExtra: INT
        #hInstance: HINSTANCE
        #hIcon: HICON
        #hCursor: HCURSOR
        #hbrBackground: HBRUSH
        #lpszMenuName: LPCSTR
        #lpszClassName: LPCSTR


class MONITORINFO:
    class ARCH32(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = []
        lookUps = {}
        cbSize : DWORD
        rcMonitor : RECT
        rcWork : RECT
        dwFlags : DWORD

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))

        def initialize(self):
            self.cbSize = 40                                    # The size of this struct
            self.rcMonitor = RECT(0, 0, 1920, 1080)             # Monitor's size as a rectangle
            self.rcWork = RECT(0, 0, 1920, 1040)    # The usable work area rectangle on the monitor
            self.dwFlags = 1    # MONITORINFOF_PRIMARY - value of 1 indicates this is the primary monitor
            return self

    class ARCH64(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = []
        lookUps = {}
        cbSize: DWORD
        rcMonitor: RECT
        rcWork: RECT
        dwFlags: DWORD

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))

        def initialize(self):
            self.cbSize = 40                                    # The size of this struct
            self.rcMonitor = RECT(0, 0, 1920, 1080)             # Monitor's size as a rectangle
            self.rcWork = RECT(l=0, t=0, r=1920, b=1040)    # The usable work area rectangle on the monitor
            self.dwFlags = 1    # MONITORINFOF_PRIMARY - value of 1 indicates this is the primary monitor
            return self


class ConsoleSimulation:
    instance = None

    def __new__(cls):
        if cls.instance is None:
            cls.instance = super().__new__(cls)
            cls.instance._initialized = False
        return cls.instance

    def __init__(self):
        if getattr(self, '_initialized', False):
            return
        self.alias_exes = set()
        self._initialized = True

    def add_alias(self, exe_name: str) -> bool:
        if not exe_name:
            return False
        self.alias_exes.add(exe_name.strip().lower())
        return True

    def inputFor(self, em):
        from .sharem_filesystem import SimConsoleInput
        from ...helper.emu import ProcessEMU
        import os
        owner = getattr(em, 'process', None) or em
        if not hasattr(owner, 'consoleInput'):
            state = SimConsoleInput()
            if not isinstance(em, ProcessEMU) and 'BEAST_CONSOLE_LINE' in os.environ:
                state.queueText(os.environ['BEAST_CONSOLE_LINE'] + '\r')
            owner.consoleInput = state
        return owner.consoleInput


    def get_exes_length_a(self) -> int:
        if not self.alias_exes:
            return 0
        total_chars = sum(len(exe) + 1 for exe in self.alias_exes) + 1
        return total_chars

    def get_exes_length_w(self) -> int:
        if not self.alias_exes:
            return 0
        return self.get_exes_length_a() * 2


def makeConsoleSimulation():
    return ConsoleSimulation()

def get_console_sim(em: EMU) -> ConsoleSimulation:
    if not hasattr(em, 'console_sim') or em.console_sim is None:
        em.console_sim = ConsoleSimulation()
    return em.console_sim


# SECURITY_DESCRIPTOR_CONTROL Flags (winnt.h)
SE_OWNER_DEFAULTED       = 0x0001
SE_GROUP_DEFAULTED       = 0x0002
SE_DACL_PRESENT          = 0x0004
SE_DACL_DEFAULTED        = 0x0008
SE_SACL_PRESENT          = 0x0010
SE_SACL_DEFAULTED        = 0x0020
SE_DACL_AUTO_INHERIT_REQ = 0x0100
SE_SACL_AUTO_INHERIT_REQ = 0x0200
SE_DACL_AUTO_INHERITED   = 0x0400
SE_SACL_AUTO_INHERITED   = 0x0800
SE_DACL_PROTECTED        = 0x1000
SE_SACL_PROTECTED        = 0x2000
SE_RM_CONTROL_VALID      = 0x4000
SE_SELF_RELATIVE         = 0x8000

# --- Absolute Format Structures ---

class SECURITY_DESCRIPTOR32(C.Structure):
    """32-bit Absolute SECURITY_DESCRIPTOR (Size: 20 bytes / 0x14)"""
    _fields_ = [
        ("Revision", C.c_uint8),    # 0x00: BYTE
        ("Sbz1",     C.c_uint8),    # 0x01: BYTE (Zero alignment)
        ("Control",  C.c_uint16),   # 0x02: WORD (SECURITY_DESCRIPTOR_CONTROL)
        ("Owner",    C.c_uint32),   # 0x04: PSID (4-byte pointer)
        ("Group",    C.c_uint32),   # 0x08: PSID (4-byte pointer)
        ("Sacl",     C.c_uint32),   # 0x0C: PACL (4-byte pointer)
        ("Dacl",     C.c_uint32),   # 0x10: PACL (4-byte pointer)
    ]

class SECURITY_DESCRIPTOR64(C.Structure):
    """64-bit Absolute SECURITY_DESCRIPTOR (Size: 40 bytes / 0x28)"""
    _fields_ = [
        ("Revision", C.c_uint8),    # 0x00: BYTE
        ("Sbz1",     C.c_uint8),    # 0x01: BYTE
        ("Control",  C.c_uint16),   # 0x02: WORD
        # ctypes inserts 4 bytes implicit padding here for 8-byte pointer alignment
        ("Owner",    C.c_uint64),   # 0x08: PSID (8-byte pointer)
        ("Group",    C.c_uint64),   # 0x10: PSID (8-byte pointer)
        ("Sacl",     C.c_uint64),   # 0x18: PACL (8-byte pointer)
        ("Dacl",     C.c_uint64),   # 0x20: PACL (8-byte pointer)
    ]

# --- Self-Relative Format Structure ---

class SECURITY_DESCRIPTOR_RELATIVE(C.Structure):
    """Self-Relative SECURITY_DESCRIPTOR (Size: 20 bytes / 0x14 for both x86/x64)"""
    _fields_ = [
        ("Revision", C.c_uint8),    # 0x00: BYTE
        ("Sbz1",     C.c_uint8),    # 0x01: BYTE
        ("Control",  C.c_uint16),   # 0x02: WORD
        ("Owner",    C.c_uint32),   # 0x04: DWORD (Byte offset from start of struct)
        ("Group",    C.c_uint32),   # 0x08: DWORD (Byte offset from start of struct)
        ("Sacl",     C.c_uint32),   # 0x0C: DWORD (Byte offset from start of struct)
        ("Dacl",     C.c_uint32),   # 0x10: DWORD (Byte offset from start of struct)
    ]
#------------------------------------------------------------------------

# Struct DISPLAY_DEVICEA
# Alias Names: _DISPLAY_DEVICEA
# Alias Pointer Names:  *PDISPLAY_DEVICEA, *LPDISPLAY_DEVICEA;

def get_DISPLAY_DEVICEA(uc: Uc, address: int, em: EMU):
    return DISPLAY_DEVICEA.from_buffer_copy(uc.mem_read(address, sizeof(DISPLAY_DEVICEA)))

# Struct Aliases:
# get__DISPLAY_DEVICEA = get_DISPLAY_DEVICEA

# Struct Pointers:
PDISPLAY_32BIT = POINTER_32BIT
PDISPLAY_64BIT = POINTER_64BIT
LPDISPLAY_32BIT = POINTER_32BIT
LPDISPLAY_64BIT = POINTER_64BIT

class DISPLAY_DEVICEA(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
    types = ['DWORD','CHAR','CHAR','DWORD','CHAR','CHAR']
    lookUps = {}

    # Struct Members
    cb: DWORD
    DeviceName: CHAR * 32
    DeviceString: CHAR * 128
    StateFlags: DWORD
    DeviceID: CHAR * 128
    DeviceKey: CHAR * 128

    def writeToMemory(self, uc: Uc, address: int):
        uc.mem_write(address, bytes(self))

    def screenDC(self):
        self.cb = sizeof(self)
        self.DeviceName = '\\\\.\\DISPLAY1\\Monitor0'
        self.DeviceString = 'GENEREIC PNP MONITOR'
        self.StateFlags = 0x1
        #self.DeviceID = not used
        #self.DeviceKey = reserved

# Struct DISPLAY_DEVICEW
# Alias Names: _DISPLAY_DEVICEW
# Alias Pointer Names: PDISPLAY_DEVICEW, LPDISPLAY_DEVICEW

def get_DISPLAY_DEVICEW(uc: Uc, address: int, em: EMU):
    return DISPLAY_DEVICEW.from_buffer_copy(uc.mem_read(address, sizeof(DISPLAY_DEVICEW)))

# Struct Aliases:
# get__DISPLAY_DEVICEW = get_DISPLAY_DEVICEW

# Struct Pointers:
PDISPLAY_DEVICEW_32BIT = POINTER_32BIT
PDISPLAY_DEVICEW_64BIT = POINTER_64BIT
LPDISPLAY_DEVICEW_32BIT = POINTER_32BIT
LPDISPLAY_DEVICEW_64BIT = POINTER_64BIT

class DISPLAY_DEVICEW(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
    types = ['DWORD', 'WCHAR', 'WCHAR', 'DWORD', 'WCHAR', 'WCHAR']
    lookUps = {}

    # Struct Members
    cb: DWORD
    DeviceName: WCHAR * 32
    DeviceString: WCHAR * 128
    StateFlags: DWORD
    DeviceID: WCHAR * 128
    DeviceKey: WCHAR * 128

    def writeToMemory(self, uc: Uc, address: int):
        uc.mem_write(address, bytes(self))

    def screenDC(self):
        self.cb = sizeof(self)
        self.DeviceName = '\\\\.\\DISPLAY1\\Monitor0'
        self.DeviceString = 'GENEREIC PNP MONITOR'
        self.StateFlags = 0x1
        #self.DeviceID = not used
        #self.DeviceKey = reserved


## Struct VIDEOPARAMETERS 
## Alias Names: _VIDEOPARAMETERS
## Alias Pointer Names: *PVIDEOPARAMETERS

#def get_VIDEOPARAMETERS(uc: Uc, address: int, em: EMU):
#    return VIDEOPARAMETERS.from_buffer_copy(uc.mem_read(address, sizeof(VIDEOPARAMETERS)))

## Struct Aliases:
## get__VIDEOPARAMETERS = get_VIDEOPARAMETERS

## Struct Pointers:
#PVIDEOPARAMETERS_32BIT = POINTER_32BIT
#PVIDEOPARAMETERS_64BIT = POINTER_64BIT

#class VIDEOPARAMETERS (LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
#    types = ['GUID','ULONG','ULONG','ULONG','ULONG','ULONG','ULONG','ULONG','ULONG','ULONG','ULONG','ULONG','ULONG','ULONG','ULONG','ULONG','ULONG','ULONG','ULONG','ULONG','ULONG','ULONG','UCHAR']
#    names = ['guid','dwOffset','dwCommand','dwFlags','dwMode','dwTVStandard','dwAvailableModes','dwAvailableTVStandard','dwFlickerFilter','dwOverScanX','dwOverScanY','dwMaxUnscaledX','dwMaxUnscaledY','dwPositionX','dwPositionY','dwBrightness','dwContrast','dwCPType','dwCPCommand','dwCPStandard','dwCPKey','bCP_APSTriggerBits','bOEMCopyProtection']
#    __slots__ = ('guid','dwOffset','dwCommand','dwFlags','dwMode','dwTVStandard','dwAvailableModes','dwAvailableTVStandard','dwFlickerFilter','dwOverScanX','dwOverScanY','dwMaxUnscaledX','dwMaxUnscaledY','dwPositionX','dwPositionY','dwBrightness','dwContrast','dwCPType','dwCPCommand','dwCPStandard','dwCPKey','bCP_APSTriggerBits','bOEMCopyProtection')
#    _fields_ = [('guid', GUID ),('dwOffset', ULONG),('dwCommand', ULONG),('dwFlags', ULONG),('dwMode', ULONG),('dwTVStandard', ULONG),('dwAvailableModes', ULONG),('dwAvailableTVStandard', ULONG),('dwFlickerFilter', ULONG),('dwOverScanX', ULONG),('dwOverScanY', ULONG),('dwMaxUnscaledX', ULONG),('dwMaxUnscaledY', ULONG),('dwPositionX', ULONG),('dwPositionY', ULONG),('dwBrightness', ULONG),('dwContrast', ULONG),('dwCPType', ULONG),('dwCPCommand', ULONG),('dwCPStandard', ULONG),('dwCPKey', ULONG),('bCP_APSTriggerBits', ULONG),('bOEMCopyProtection', UCHAR*256)]

#    def writeToMemory(self, uc: Uc, address: int):
#        uc.mem_write(address, bytes(self))


# Struct tagTRACKMOUSEEVENT
# Alias Names: TRACKMOUSEEVENT
# Alias Pointer Names: LPTRACKMOUSEEVENT

def get_tagTRACKMOUSEEVENT(uc: Uc, address: int, em: EMU):
    if em.arch == 32:
        return tagTRACKMOUSEEVENT.ARCH32.from_buffer_copy(uc.mem_read(address, sizeof(tagTRACKMOUSEEVENT.ARCH32)))
    else:
        return tagTRACKMOUSEEVENT.ARCH64.from_buffer_copy(uc.mem_read(address, sizeof(tagTRACKMOUSEEVENT.ARCH64)))

# Struct Aliases:
# get_TRACKMOUSEEVENT = get_tagTRACKMOUSEEVENT

# Struct Pointers:
LPTRACKMOUSEEVENT_32BIT = POINTER_32BIT
LPTRACKMOUSEEVENT_64BIT = POINTER_64BIT

class tagTRACKMOUSEEVENT:

    class ARCH32(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['DWORD', 'DWORD', 'HWND', 'DWORD']
        rv = {2147483648: 'TME_CANCEL', 1: 'TME_HOVER', 2: 'TME_LEAVE', 16: 'TME_NONCLIENT', 1073741824: 'TME_QUERY'}
        lookUps = {1: rv}

        # Struct Members
        cbSize: DWORD
        dwFlags: DWORD
        hwndTrack: HWND_32BIT
        dwHoverTime: DWORD

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))

    class ARCH64(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['DWORD', 'DWORD', 'HWND', 'DWORD']
        rv = {2147483648: 'TME_CANCEL', 1: 'TME_HOVER', 2: 'TME_LEAVE', 16: 'TME_NONCLIENT', 1073741824: 'TME_QUERY'}
        lookUps = {1: rv}

        # Struct Members
        cbSize: DWORD
        dwFlags: DWORD
        hwndTrack: HWND_64BIT
        dwHoverTime: DWORD

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))


# Struct ICONINFO
# Alias Names: _ICONINFO
# Alias Pointer Names:

def get_ICONINFO(uc: Uc, address: int, em: EMU):
    if em.arch == 32:
        return ICONINFO.ARCH32.from_buffer_copy(uc.mem_read(address, sizeof(ICONINFO.ARCH32)))
    else:
        return ICONINFO.ARCH64.from_buffer_copy(uc.mem_read(address, sizeof(ICONINFO.ARCH64)))

# Struct Aliases:
# get__ICONINFO = get_ICONINFO

class ICONINFO:

    class ARCH32(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['BOOL', 'DWORD', 'DWORD', 'HBITMAP', 'HBITMAP']
        lookUps = {}

        # Struct Members
        fIcon: BOOL
        xHotspot: DWORD
        yHotspot: DWORD
        hbmMask: HBITMAP_32BIT
        hbmColor: HBITMAP_32BIT

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))

    class ARCH64(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['BOOL', 'DWORD', 'DWORD', 'HBITMAP', 'HBITMAP']
        lookUps = {}

        # Struct Members
        fIcon: BOOL
        xHotspot: DWORD
        yHotspot: DWORD
        hbmMask: HBITMAP_64BIT
        hbmColor: HBITMAP_64BIT

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))



# Struct tagMINMAXINFO
# Alias Names: MINMAXINFO
# Alias Pointer Names: PMINMAXINFO, LPMINMAXINFO

def get_tagMINMAXINFO(uc: Uc, address: int, em: EMU):
    if em.arch == 32:
        return tagMINMAXINFO.ARCH32.from_buffer_copy(uc.mem_read(address, sizeof(tagMINMAXINFO.ARCH32)))
    else:
        return tagMINMAXINFO.ARCH64.from_buffer_copy(uc.mem_read(address, sizeof(tagMINMAXINFO.ARCH64)))

# Struct Aliases:
# get_MINMAXINFO = get_tagMINMAXINFO

# Struct Pointers:
PMINMAXINFO_32BIT = POINTER_32BIT
PMINMAXINFO_64BIT = POINTER_64BIT
LPMINMAXINFO_32BIT = POINTER_32BIT
LPMINMAXINFO_64BIT = POINTER_64BIT

class tagMINMAXINFO:

    class ARCH32(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['POINT', 'POINT', 'POINT', 'POINT', 'POINT']
        lookUps = {}

        # Struct Members
        ptReserved: POINT
        ptMaxSize: POINT
        ptMaxPosition: POINT
        ptMinTrackSize: POINT
        ptMaxTrackSize: POINT

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))

    class ARCH64(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['POINT', 'POINT', 'POINT', 'POINT', 'POINT']
        lookUps = {}

        # Struct Members
        ptReserved: POINT
        ptMaxSize: POINT
        ptMaxPosition: POINT
        ptMinTrackSize: POINT
        ptMaxTrackSize: POINT

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))
            
class DCB(C.LittleEndianStructure):
    _fields_ = [('DCBlength', C.c_uint32), ('BaudRate', C.c_uint32), ('Flags', C.c_uint32), ('wReserved', C.c_uint16), ('XonLim', C.c_uint16), ('XoffLim', C.c_uint16), ('ByteSize', C.c_ubyte), ('Parity', C.c_ubyte), ('StopBits', C.c_ubyte), ('XonChar', C.c_char), ('XoffChar', C.c_char), ('ErrorChar', C.c_char), ('EofChar', C.c_char), ('EvtChar', C.c_char), ('wReserved1', C.c_uint16)]
    types = ['DWORD', 'DWORD', 'DWORD', 'WORD', 'WORD', 'WORD', 'BYTE', 'BYTE', 'BYTE', 'CHAR', 'CHAR', 'CHAR', 'CHAR', 'CHAR', 'WORD']
    lookUps = {7: {0: 'NOPARITY', 1: 'ODDPARITY', 2: 'EVENPARITY', 3: 'MARKPARITY', 4: 'SPACEPARITY'}, 8: {0: 'ONESTOPBIT', 1: 'ONE5STOPBITS', 2: 'TWOSTOPBITS'}}

def get_DCB(uc: Uc, address: int, em: EMU):
    return DCB.from_buffer_copy(uc.mem_read(address, C.sizeof(DCB)))

class COMMTIMEOUTS(C.LittleEndianStructure):
    _fields_ = [('ReadIntervalTimeout', C.c_uint32), ('ReadTotalTimeoutMultiplier', C.c_uint32), ('ReadTotalTimeoutConstant', C.c_uint32), ('WriteTotalTimeoutMultiplier', C.c_uint32), ('WriteTotalTimeoutConstant', C.c_uint32)]
    types = ['DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD']
    lookUps = {}

def get_COMMTIMEOUTS(uc: Uc, address: int, em: EMU):
    return COMMTIMEOUTS.from_buffer_copy(uc.mem_read(address, C.sizeof(COMMTIMEOUTS)))


# Struct _SHELLEXECUTEINFOA
# Alias Names: SHELLEXECUTEINFOA
# Alias Pointer Names: *LPSHELLEXECUTEINFOA

def get_SHELLEXECUTEINFOA(uc: Uc, address: int, em: EMU):
    if em.arch == 32:
        return SHELLEXECUTEINFOA.ARCH32.from_buffer_copy(uc.mem_read(address, sizeof(SHELLEXECUTEINFOA.ARCH32)))
    else:
        return SHELLEXECUTEINFOA.ARCH64.from_buffer_copy(uc.mem_read(address, sizeof(SHELLEXECUTEINFOA.ARCH64)))

# Struct Aliases:
# get__SHELLEXECUTEINFOA = get_SHELLEXECUTEINFOA

# Struct Pointers:
LPSHELLEXECUTEINFOA_32BIT = POINTER_32BIT
LPSHELLEXECUTEINFOA_64BIT = POINTER_64BIT

class SHELLEXECUTEINFOA_Helpers:
    # Sub Structures/Unions
    class Union_32BIT(LittleEndianUnion, metaclass=UnionFieldsFromTypeHints):
        types = ['HANDLE', 'HANDLE']
        lookUps = {}

        # Struct Members
        hIcon: HANDLE_32BIT
        hMonitor: HANDLE_32BIT

    class Union_64BIT(LittleEndianUnion, metaclass=UnionFieldsFromTypeHints):
        types = ['HANDLE', 'HANDLE']
        lookUps = {}

        # Struct Members
        hIcon: HANDLE_64BIT
        hMonitor: HANDLE_64BIT

class SHELLEXECUTEINFOA:

    class ARCH32(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['DWORD', 'ULONG', 'HWND', 'LPCSTR', 'LPCSTR', 'LPCSTR', 'LPCSTR', 'int', 'HINSTANCE', 'void', 'LPCSTR', 'HKEY', 'DWORD', 'union', 'HANDLE']
        lookUps = {1: ReverseLookUps.ShellExecute.Mask, 7: ReverseLookUps.ShellExecute.cmdShow}

        # Struct Members
        cbSize: DWORD
        fMask: ULONG
        hwnd: HWND_32BIT
        lpVerb: LPCSTR_32BIT
        lpFile: LPCSTR_32BIT
        lpParameters: LPCSTR_32BIT
        lpDirectory: LPCSTR_32BIT
        nShow: INT
        hInstApp: HINSTANCE_32BIT
        lpIDList: PVOID_32BIT
        lpClass: LPCSTR_32BIT
        hkeyClass: HKEY_32BIT
        dwHotKey: DWORD
        DUMMYUNIONNAME: SHELLEXECUTEINFOA_Helpers.Union_32BIT
        hProcess: HANDLE_32BIT

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))

    class ARCH64(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['DWORD', 'ULONG', 'HWND', 'LPCSTR', 'LPCSTR', 'LPCSTR', 'LPCSTR', 'int', 'HINSTANCE', 'void', 'LPCSTR', 'HKEY', 'DWORD', 'union', 'HANDLE']
        lookUps = {1: ReverseLookUps.ShellExecute.Mask, 7: ReverseLookUps.ShellExecute.cmdShow}

        # Struct Members
        cbSize: DWORD
        fMask: ULONG
        hwnd: HWND_64BIT
        lpVerb: LPCSTR_64BIT
        lpFile: LPCSTR_64BIT
        lpParameters: LPCSTR_64BIT
        lpDirectory: LPCSTR_64BIT
        nShow: INT
        hInstApp: HINSTANCE_64BIT
        lpIDList: PVOID_64BIT
        lpClass: LPCSTR_64BIT
        hkeyClass: HKEY_64BIT
        dwHotKey: DWORD
        DUMMYUNIONNAME: SHELLEXECUTEINFOA_Helpers.Union_64BIT
        hProcess: HANDLE_64BIT

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))

# Struct _SHELLEXECUTEINFOW
# Alias Names: SHELLEXECUTEINFOW
# Alias Pointer Names: *LPSHELLEXECUTEINFOW

def get_SHELLEXECUTEINFOW(uc: Uc, address: int, em: EMU):
    if em.arch == 32:
        return SHELLEXECUTEINFOW.ARCH32.from_buffer_copy(uc.mem_read(address, sizeof(SHELLEXECUTEINFOW.ARCH32)))
    else:
        return SHELLEXECUTEINFOW.ARCH64.from_buffer_copy(uc.mem_read(address, sizeof(SHELLEXECUTEINFOW.ARCH64)))

# Struct Aliases:
# get__SHELLEXECUTEINFOW = get_SHELLEXECUTEINFOW

# Struct Pointers:
LPSHELLEXECUTEINFOW_32BIT = POINTER_32BIT
LPSHELLEXECUTEINFOW_64BIT = POINTER_64BIT

class SHELLEXECUTEINFOW_Helpers:
    # Sub Structures/Unions
    class Union_32BIT(LittleEndianUnion, metaclass=UnionFieldsFromTypeHints):
        types = ['HANDLE', 'HANDLE']
        lookUps = {}

        # Union Members
        hIcon: HANDLE_32BIT
        hMonitor: HANDLE_32BIT

    class Union_64BIT(LittleEndianUnion, metaclass=UnionFieldsFromTypeHints):
        types = ['HANDLE', 'HANDLE']
        lookUps = {}

        # Union Members
        hIcon: HANDLE_64BIT
        hMonitor: HANDLE_64BIT

class SHELLEXECUTEINFOW:

    class ARCH32(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['DWORD', 'ULONG', 'HWND', 'LPCWSTR', 'LPCWSTR', 'LPCWSTR', 'LPCWSTR', 'int', 'HINSTANCE', 'void', 'LPCWSTR', 'HKEY', 'DWORD', 'union', 'HANDLE']
        lookUps = {1: ReverseLookUps.ShellExecute.Mask, 7: ReverseLookUps.ShellExecute.cmdShow}

        # Struct Members
        cbSize: DWORD
        fMask: ULONG
        hwnd: HWND_32BIT
        lpVerb: LPCWSTR_32BIT
        lpFile: LPCWSTR_32BIT
        lpParameters: LPCWSTR_32BIT
        lpDirectory: LPCWSTR_32BIT
        nShow: INT
        hInstApp: HINSTANCE_32BIT
        lpIDList: PVOID_32BIT
        lpClass: LPCWSTR_32BIT
        hkeyClass: HKEY_32BIT
        dwHotKey: DWORD
        DUMMYUNIONNAME: SHELLEXECUTEINFOW_Helpers.Union_32BIT
        hProcess: HANDLE_32BIT

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))

    class ARCH64(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['DWORD', 'ULONG', 'HWND', 'LPCWSTR', 'LPCWSTR', 'LPCWSTR', 'LPCWSTR', 'int', 'HINSTANCE', 'void', 'LPCWSTR', 'HKEY', 'DWORD', 'union', 'HANDLE']
        lookUps = {1: ReverseLookUps.ShellExecute.Mask, 7: ReverseLookUps.ShellExecute.cmdShow}

        # Struct Members
        cbSize: DWORD
        fMask: ULONG
        hwnd: HWND_64BIT
        lpVerb: LPCWSTR_64BIT
        lpFile: LPCWSTR_64BIT
        lpParameters: LPCWSTR_64BIT
        lpDirectory: LPCWSTR_64BIT
        nShow: INT
        hInstApp: HINSTANCE_64BIT
        lpIDList: PVOID_64BIT
        lpClass: LPCWSTR_64BIT
        hkeyClass: HKEY_64BIT
        dwHotKey: DWORD
        DUMMYUNIONNAME: SHELLEXECUTEINFOW_Helpers.Union_64BIT
        hProcess: HANDLE_64BIT

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))

# Struct WSAPROTOCOLCHAIN
# Alias Names: _WSAPROTOCOLCHAIN
# Alias Pointer Names: LPWSAPROTOCOLCHAIN

def get_WSAPROTOCOLCHAIN(uc: Uc, address: int, em: EMU):
    return WSAPROTOCOLCHAIN.from_buffer_copy(uc.mem_read(address, sizeof(WSAPROTOCOLCHAIN)))

# Struct Aliases:
# get__WSAPROTOCOLCHAIN = get_WSAPROTOCOLCHAIN

# Struct Pointers:
LPWSAPROTOCOLCHAIN_32BIT = POINTER_32BIT
LPWSAPROTOCOLCHAIN_64BIT = POINTER_64BIT

class WSAPROTOCOLCHAIN(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
    types = ['int', 'DWORD']
    lookUps = {}

    # Struct Members
    ChainLen: INT
    ChainEntries: DWORD * 7

    def writeToMemory(self, uc: Uc, address: int):
        uc.mem_write(address, bytes(self))


# Struct WSAPROTOCOL_INFOA
# Alias Names: _WSAPROTOCOL_INFOA
# Alias Pointer Names: LPWSAPROTOCOL_INFOA

def get_WSAPROTOCOL_INFOA(uc: Uc, address: int, em: EMU):
    return WSAPROTOCOL_INFOA.from_buffer_copy(uc.mem_read(address, sizeof(WSAPROTOCOL_INFOA)))

# Struct Aliases:
# get__WSAPROTOCOL_INFOA = get_WSAPROTOCOL_INFOA

# Struct Pointers:
LPWSAPROTOCOL_INFOA_32BIT = POINTER_32BIT
LPWSAPROTOCOL_INFOA_64BIT = POINTER_64BIT

class WSAPROTOCOL_INFOA(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
    types = ['DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'GUID', 'DWORD', 'WSAPROTOCOLCHAIN', 'int', 'int', 'int', 'int', 'int', 'int', 'int', 'int', 'int', 'DWORD', 'DWORD', 'CHAR']
    lookUps = {0: ReverseLookUps.Socket.ServiceFlags, 9: ReverseLookUps.Socket.Af, 12: ReverseLookUps.Socket.Type, 13: ReverseLookUps.Socket.Protocol, 15: ReverseLookUps.Socket.NetworkByteOrder, 16: ReverseLookUps.Socket.SecurityScheme}

    # Struct Members
    dwServiceFlags1: DWORD
    dwServiceFlags2: DWORD
    dwServiceFlags3: DWORD
    dwServiceFlags4: DWORD
    dwProviderFlags: DWORD
    ProviderId: GUID
    dwCatalogEntryId: DWORD
    ProtocolChain: WSAPROTOCOLCHAIN
    iVersion: INT
    iAddressFamily: INT
    iMaxSockAddr: INT
    iMinSockAddr: INT
    iSocketType: INT
    iProtocol: INT
    iProtocolMaxOffset: INT
    iNetworkByteOrder: INT
    iSecurityScheme: INT
    dwMessageSize: DWORD
    dwProviderReserved: DWORD
    szProtocol: CHAR*256

    def writeToMemory(self, uc: Uc, address: int):
        uc.mem_write(address, bytes(self))

# Struct WSAPROTOCOL_INFOW
# Alias Names: _WSAPROTOCOL_INFOW
# Alias Pointer Names: LPWSAPROTOCOL_INFOW

def get_WSAPROTOCOL_INFOW(uc: Uc, address: int, em: EMU):
    return WSAPROTOCOL_INFOW.from_buffer_copy(uc.mem_read(address, sizeof(WSAPROTOCOL_INFOW)))

# Struct Aliases:
# get__WSAPROTOCOL_INFOW = get_WSAPROTOCOL_INFOW

# Struct Pointers:
LPWSAPROTOCOL_INFOW_32BIT = POINTER_32BIT
LPWSAPROTOCOL_INFOW_64BIT = POINTER_64BIT

class WSAPROTOCOL_INFOW(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
    types = ['DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'GUID', 'DWORD', 'WSAPROTOCOLCHAIN', 'int', 'int', 'int', 'int', 'int', 'int', 'int', 'int', 'int', 'DWORD', 'DWORD', 'WCHAR']
    lookUps = {0: ReverseLookUps.Socket.ServiceFlags, 9: ReverseLookUps.Socket.Af, 12: ReverseLookUps.Socket.Type, 13: ReverseLookUps.Socket.Protocol, 15: ReverseLookUps.Socket.NetworkByteOrder, 16: ReverseLookUps.Socket.SecurityScheme}

    # Struct Members
    dwServiceFlags1: DWORD
    dwServiceFlags2: DWORD
    dwServiceFlags3: DWORD
    dwServiceFlags4: DWORD
    dwProviderFlags: DWORD
    ProviderId: GUID
    dwCatalogEntryId: DWORD
    ProtocolChain: WSAPROTOCOLCHAIN
    iVersion: INT
    iAddressFamily: INT
    iMaxSockAddr: INT
    iMinSockAddr: INT
    iSocketType: INT
    iProtocol: INT
    iProtocolMaxOffset: INT
    iNetworkByteOrder: INT
    iSecurityScheme: INT
    dwMessageSize: DWORD
    dwProviderReserved: DWORD
    szProtocol: WCHAR*256

    def writeToMemory(self, uc: Uc, address: int):
        uc.mem_write(address, bytes(self))

# Struct OVERLAPPED 
# Alias Names: _OVERLAPPED
# Alias Pointer Names: LPWSAPROTOCOL_INFOW

# def get_OVERLAPPED(uc: Uc, address: int, em: EMU):
    # return OVERLAPPED.from_buffer_copy(uc.mem_read(address, sizeof(OVERLAPPED)))

# Struct Aliases:
# get__OVERLAPPED = get_OVERLAPPED

# Struct Pointers:
# LPWSAPROTOCOL_INFOW_32BIT = POINTER_32BIT
# LPWSAPROTOCOL_INFOW_64BIT = POINTER_64BIT
# class OVERLAPPED_Helpers:
#     #sub structures
#     class dummyStruct(LittleEndianUnion):
#         types = ['DWORD', 'DWORD']
#         __slots__ = ('Offset', 'OffsetHigh')
#         lookUps = {}
#         _fields_ = [('Offset',DWORD),('OffsetHigh',DWORD)]
#     class dummyUnion(LittleEndianUnion):
#         types = ['union', 'PVOID']
#         __slots__ = ('DUMMYSTRUCTNAME', 'Pointer')
#         lookUps = {}
#         _fields_ = [('DUMMYSTRUCTNAME',OVERLAPPED_Helpers.dummyStruct),('Pointer',PVOID)]

# class OVERLAPPED(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
#     types = ['ULONG_PTR', 'ULONG_PTR', 'union', 'HANDLE']
#     __slots__ = ('Internal','InternalHigh','DUMMYUNIONNAME','hEvent')
#     lookUps = {}
#     _fields_ = [('Internal',ULONG_PTR),('InternalHigh',ULONG_PTR),(DUMMYUNIONNAME,OVERLAPPED_Helpers.dummyUnion),('hEvent',HANDLE)]

#     def writeToMemory(self, uc: Uc, address: int):
#         uc.mem_write(address, bytes(self))

# Struct WIN32_FIND_DATAA 
# Alias Names: _WIN32_FIND_DATAA
# Alias Pointer Names: WIN32_FIND_DATAA

def get_WIN32_FIND_DATAA(uc: Uc, address: int, em: EMU):
    return WIN32_FIND_DATAA.from_buffer_copy(uc.mem_read(address, sizeof(WIN32_FIND_DATAA)))

# Struct Aliases:
# get__OVERLAPPED = get_OVERLAPPED

# Struct Pointers:
# LPWSAPROTOCOL_INFOW_32BIT = POINTER_32BIT
# LPWSAPROTOCOL_INFOW_64BIT = POINTER_64BIT

class WIN32_FIND_DATAA(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
    types = ['DWORD','FILETIME','FILETIME','FILETIME','DWORD','DWORD','DWORD','DWORD','WCHAR','WCHAR','DWORD','DWORD','WORD']
    lookUps = {}
    #dwFileAttributes -> ReverseLookup from the files class
    #create some file time structures for the next three
    #Highword/lowword file size, if need help getting high low look @ filetime as filetime where it split the time into high and low
    #cFileName = fileName, get this from the handle/filesystem
    #Alt file name 1 period, no spaces, 1-8 characters in length followed by extension[1-3 length]
    
    # Struct Members
    dwFileAttributes: DWORD
    ftCreationTime: FILETIME
    ftLastAccessTime: FILETIME
    ftLastWriteTime: FILETIME
    nFileSizeHigh: DWORD
    nFileSizeLow: DWORD
    dwReserved0: DWORD
    dwReserved1: DWORD
    cFileName: CHAR * MAX_PATH
    cAlternateFileName: CHAR * 14
    # dwFileType: DWORD # Obsolete Member that would be used on MacOS
    # dwCreatorType: DWORD # Obsolete Member that would be used on MacOS
    # wFinderFlags: WORD # Obsolete Member that would be used on MacOS

    def writeToMemory(self, uc: Uc, address: int):
        uc.mem_write(address, bytes(self))

    # def fileReturn(self,timeB1,timeB2,timeb3,filesize,filename,altFileName):
    #     self.dwFileAttributes = 0x80 #normal
    #     self.ftCreationTime = get_FILETIME(uc,buffer1,em)
    #     self.ftLastAccessTime = get_FILETIME(uc,buffer2,em)
    #     self.ftLastWriteTime = get_FILETIME(uc,buffer3,em)
    #     self.nFileSizeHigh = filesize >> 32
    #     self.nFileSizeLow = filesize & 0xffffffff
    #     self.cFileName = filename
    #     self.cAlternateFileName = altFileName

# Struct WIN32_FIND_DATAW
# Alias Names: _WIN32_FIND_DATAW
# Alias Pointer Names: *PWIN32_FIND_DATAW, *LPWIN32_FIND_DATAW

def get_WIN32_FIND_DATAW(uc: Uc, address: int, em: EMU):
    return WIN32_FIND_DATAW.from_buffer_copy(uc.mem_read(address, sizeof(WIN32_FIND_DATAW)))

# Struct Aliases:
# get__WIN32_FIND_DATAW = get_WIN32_FIND_DATAW

# Struct Pointers:
PWIN32_FIND_DATAW_32BIT = POINTER_32BIT
PWIN32_FIND_DATAW_64BIT = POINTER_64BIT
LPWIN32_FIND_DATAW_32BIT = POINTER_32BIT
LPWIN32_FIND_DATAW_64BIT = POINTER_64BIT

class WIN32_FIND_DATAW(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
    types = ['DWORD', 'FILETIME', 'FILETIME', 'FILETIME', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'WCHAR', 'WCHAR', 'DWORD', 'DWORD','WORD']
    lookUps = {}

    # Struct Members
    dwFileAttributes: DWORD
    ftCreationTime: FILETIME
    ftLastAccessTime: FILETIME
    ftLastWriteTime: FILETIME
    nFileSizeHigh: DWORD
    nFileSizeLow: DWORD
    dwReserved0: DWORD
    dwReserved1: DWORD
    cFileName: WCHAR * MAX_PATH
    cAlternateFileName: WCHAR * 14
    # dwFileType: DWORD # Obsolete Member that would be used on MacOS
    # dwCreatorType: DWORD # Obsolete Member that would be used on MacOS
    # wFinderFlags: WORD # Obsolete Member that would be used on MacOS

    def writeToMemory(self, uc: Uc, address: int):
        uc.mem_write(address, bytes(self))

# Struct NETRESOURCEA
# Alias Names: _NETRESOURCEA
# Alias Pointer Names: LPNETRESOURCEA

def get_NETRESOURCEA(uc: Uc, address: int, em: EMU):
    if em.arch == 32:
        return NETRESOURCEA.ARCH32.from_buffer_copy(uc.mem_read(address, sizeof(NETRESOURCEA.ARCH32)))
    else:
        return NETRESOURCEA.ARCH64.from_buffer_copy(uc.mem_read(address, sizeof(NETRESOURCEA.ARCH64)))

# Struct Aliases:
# get__NETRESOURCEA = get_NETRESOURCEA

# Struct Pointers:
LPNETRESOURCEA_32BIT = POINTER_32BIT
LPNETRESOURCEA_64BIT = POINTER_64BIT

class NETRESOURCEA:

    class ARCH32(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['DWORD', 'DWORD', 'DWORD', 'DWORD', 'LPSTR', 'LPSTR', 'LPSTR', 'LPSTR']
        lookUps = {0: ReverseLookUps.Net.Scope, 1: ReverseLookUps.Net.Type, 2: ReverseLookUps.Net.Display, 3: ReverseLookUps.Net.Usage}

        # Struct Members
        dwScope: DWORD
        dwType: DWORD
        dwDisplayType: DWORD
        dwUsage: DWORD
        lpLocalName: LPSTR_32BIT
        lpRemoteName: LPSTR_32BIT
        lpComment: LPSTR_32BIT
        lpProvider: LPSTR_32BIT

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))

    class ARCH64(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['DWORD', 'DWORD', 'DWORD', 'DWORD', 'LPSTR', 'LPSTR', 'LPSTR', 'LPSTR']
        lookUps = {0: ReverseLookUps.Net.Scope, 1: ReverseLookUps.Net.Type, 2: ReverseLookUps.Net.Display, 3: ReverseLookUps.Net.Usage}

        # Struct Members
        dwScope: DWORD
        dwType: DWORD
        dwDisplayType: DWORD
        dwUsage: DWORD
        lpLocalName: LPSTR_64BIT
        lpRemoteName: LPSTR_64BIT
        lpComment: LPSTR_64BIT
        lpProvider: LPSTR_64BIT

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))

# Struct NETRESOURCEW
# Alias Names: _NETRESOURCEW
# Alias Pointer Names: LPNETRESOURCEW

def get_NETRESOURCEW(uc: Uc, address: int, em: EMU):
    if em.arch == 32:
        return NETRESOURCEW.ARCH32.from_buffer_copy(uc.mem_read(address, sizeof(NETRESOURCEW.ARCH32)))
    else:
        return NETRESOURCEW.ARCH64.from_buffer_copy(uc.mem_read(address, sizeof(NETRESOURCEW.ARCH64)))

# Struct Aliases:
# get__NETRESOURCEW = get_NETRESOURCEW

# Struct Pointers:
LPNETRESOURCEW_32BIT = POINTER_32BIT
LPNETRESOURCEW_64BIT = POINTER_64BIT

class NETRESOURCEW:

    class ARCH32(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['DWORD', 'DWORD', 'DWORD', 'DWORD', 'LPWSTR', 'LPWSTR', 'LPWSTR', 'LPWSTR']
        lookUps = {0: ReverseLookUps.Net.Scope, 1: ReverseLookUps.Net.Type, 2: ReverseLookUps.Net.Display, 3: ReverseLookUps.Net.Usage}

        # Struct Members
        dwScope: DWORD
        dwType: DWORD
        dwDisplayType: DWORD
        dwUsage: DWORD
        lpLocalName: LPWSTR_32BIT
        lpRemoteName: LPWSTR_32BIT
        lpComment: LPWSTR_32BIT
        lpProvider: LPWSTR_32BIT

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))

    class ARCH64(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['DWORD', 'DWORD', 'DWORD', 'DWORD', 'LPWSTR', 'LPWSTR', 'LPWSTR', 'LPWSTR']
        lookUps = {0: ReverseLookUps.Net.Scope, 1: ReverseLookUps.Net.Type, 2: ReverseLookUps.Net.Display, 3: ReverseLookUps.Net.Usage}

        # Struct Members
        dwScope: DWORD
        dwType: DWORD
        dwDisplayType: DWORD
        dwUsage: DWORD
        lpLocalName: LPWSTR_64BIT
        lpRemoteName: LPWSTR_64BIT
        lpComment: LPWSTR_64BIT
        lpProvider: LPWSTR_64BIT

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))


# Struct OSVERSIONINFOA
# Alias Names: _OSVERSIONINFOA
# Alias Pointer Names: POSVERSIONINFOA, LPOSVERSIONINFOA

def get_OSVERSIONINFOA(uc: Uc, address: int, em: EMU):
    return OSVERSIONINFOA.from_buffer_copy(uc.mem_read(address, sizeof(OSVERSIONINFOA)))

# Struct Aliases:
# get__OSVERSIONINFOA = get_OSVERSIONINFOA

# Struct Pointers:
POSVERSIONINFOA_32BIT = POINTER_32BIT
POSVERSIONINFOA_64BIT = POINTER_64BIT
LPOSVERSIONINFOA_32BIT = POINTER_32BIT
LPOSVERSIONINFOA_64BIT = POINTER_64BIT

class OSVERSIONINFOA(UcStructure, metaclass=StructFieldsFromTypeHints):
    types = ['DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'CHAR']
    lookUps = {}

    # Struct Members
    dwOSVersionInfoSize: DWORD
    dwMajorVersion: DWORD
    dwMinorVersion: DWORD
    dwBuildNumber: DWORD
    dwPlatformId: DWORD
    szCSDVersion: CHAR * 128

    def writeToMemory(self, uc: Uc, address: int):
        uc.mem_write(address, bytes(self))


# Struct OSVERSIONINFOW
# Alias Names: _OSVERSIONINFOW, RTL_OSVERSIONINFOW
# Alias Pointer Names: POSVERSIONINFOW, LPOSVERSIONINFOW, PRTL_OSVERSIONINFOW

def get_OSVERSIONINFOW(uc: Uc, address: int, em: EMU):
    return OSVERSIONINFOW.from_buffer_copy(uc.mem_read(address, sizeof(OSVERSIONINFOW)))

# Struct Aliases:
# get__OSVERSIONINFOW = get_OSVERSIONINFOW
# get_RTL_OSVERSIONINFOW = get_OSVERSIONINFOW

# Struct Pointers:
POSVERSIONINFOW_32BIT = POINTER_32BIT
POSVERSIONINFOW_64BIT = POINTER_64BIT
LPOSVERSIONINFOW_32BIT = POINTER_32BIT
LPOSVERSIONINFOW_64BIT = POINTER_64BIT
PRTL_OSVERSIONINFOW_32BIT = POINTER_32BIT
PRTL_OSVERSIONINFOW_64BIT = POINTER_64BIT

class OSVERSIONINFOW(UcStructure, metaclass=StructFieldsFromTypeHints):
    types = ['DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'WCHAR']
    lookUps = {}

    # Struct Members
    dwOSVersionInfoSize: DWORD
    dwMajorVersion: DWORD
    dwMinorVersion: DWORD
    dwBuildNumber: DWORD
    dwPlatformId: DWORD
    szCSDVersion: (WCHAR if sizeof(WCHAR) == 2 else WORD) * 128

    def writeToMemory(self, uc: Uc, address: int):
        uc.mem_write(address, bytes(self))

# Struct OSVERSIONINFOEXA
# Alias Names: _OSVERSIONINFOEXA
# Alias Pointer Names: POSVERSIONINFOEXA, LPOSVERSIONINFOEXA

def get_OSVERSIONINFOEXA(uc: Uc, address: int, em: EMU):
    return OSVERSIONINFOEXA.from_buffer_copy(uc.mem_read(address, sizeof(OSVERSIONINFOEXA)))

# Struct Aliases:
# get__OSVERSIONINFOEXA = get_OSVERSIONINFOEXA

# Struct Pointers:
POSVERSIONINFOEXA_32BIT = POINTER_32BIT
POSVERSIONINFOEXA_64BIT = POINTER_64BIT
LPOSVERSIONINFOEXA_32BIT = POINTER_32BIT
LPOSVERSIONINFOEXA_64BIT = POINTER_64BIT

class OSVERSIONINFOEXA(UcStructure, metaclass=StructFieldsFromTypeHints):
    types = ['DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'CHAR', 'WORD', 'WORD', 'WORD', 'BYTE', 'BYTE']
    lookUps = {}

    # Struct Members
    dwOSVersionInfoSize: DWORD
    dwMajorVersion: DWORD
    dwMinorVersion: DWORD
    dwBuildNumber: DWORD
    dwPlatformId: DWORD
    szCSDVersion: CHAR * 128
    wServicePackMajor: WORD
    wServicePackMinor: WORD
    wSuiteMask: WORD
    wProductType: BYTE
    wReserved: BYTE

    def writeToMemory(self, uc: Uc, address: int):
        uc.mem_write(address, bytes(self))

# Struct OSVERSIONINFOEXW
# Alias Names: _OSVERSIONINFOEXW, RTL_OSVERSIONINFOEXW
# Alias Pointer Names: POSVERSIONINFOEXW, LPOSVERSIONINFOEXW, PRTL_OSVERSIONINFOEXW

def get_OSVERSIONINFOEXW(uc: Uc, address: int, em: EMU):
    return OSVERSIONINFOEXW.from_buffer_copy(uc.mem_read(address, sizeof(OSVERSIONINFOEXW)))

# Struct Aliases:
# get__OSVERSIONINFOEXW = get_OSVERSIONINFOEXW
# get_RTL_OSVERSIONINFOEXW = get_OSVERSIONINFOEXW

# Struct Pointers:
POSVERSIONINFOEXW_32BIT = POINTER_32BIT
POSVERSIONINFOEXW_64BIT = POINTER_64BIT
LPOSVERSIONINFOEXW_32BIT = POINTER_32BIT
LPOSVERSIONINFOEXW_64BIT = POINTER_64BIT
PRTL_OSVERSIONINFOEXW_32BIT = POINTER_32BIT
PRTL_OSVERSIONINFOEXW_64BIT = POINTER_64BIT

class OSVERSIONINFOEXW(UcStructure, metaclass=StructFieldsFromTypeHints):
    types = ['DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'WCHAR', 'WORD', 'WORD', 'WORD', 'BYTE', 'BYTE']
    lookUps = {}

    # Struct Members
    dwOSVersionInfoSize: DWORD
    dwMajorVersion: DWORD
    dwMinorVersion: DWORD
    dwBuildNumber: DWORD
    dwPlatformId: DWORD
    szCSDVersion: (WCHAR if sizeof(WCHAR) == 2 else WORD) * 128
    wServicePackMajor: WORD
    wServicePackMinor: WORD
    wSuiteMask: WORD
    wProductType: BYTE
    wReserved: BYTE

    def writeToMemory(self, uc: Uc, address: int):
        uc.mem_write(address, bytes(self))

class SHFILEINFOW(C.Structure):
    types = ['HICON', 'int', 'DWORD', 'WCHAR', 'WCHAR']
    lookUps = {}
    _fields_ = [
        ("hIcon",        POINTER_32BIT),
        ("iIcon",        C.c_int32),
        ("dwAttributes", C.c_uint32),
        ("szDisplayName", C.c_wchar * 260),
        ("szTypeName",    C.c_wchar * 80),
    ]

def get_SHFILEINFOW(uc, address, em):
    return SHFILEINFOW.from_buffer_copy(uc.mem_read(address, C.sizeof(SHFILEINFOW)))

class MSGBOXPARAMS32(C.Structure):
    types = ['UINT', 'HWND', 'HINSTANCE', 'LPCWSTR', 'LPCWSTR', 'DWORD', 'LPCWSTR', 'DWORD_PTR', 'MSGBOXCALLBACK', 'DWORD']
    lookUps = {}
    _fields_ = [
        ('cbSize', C.c_uint32),
        ('hwndOwner', C.c_uint32),
        ('hInstance', C.c_uint32),
        ('lpszText', C.c_uint32),
        ('lpszCaption', C.c_uint32),
        ('dwStyle', C.c_uint32),
        ('lpszIcon', C.c_uint32),
        ('dwContextHelpId', C.c_uint32),
        ('lpfnMsgBoxCallback', C.c_uint32),
        ('dwLanguageId', C.c_uint32),
    ]


class MSGBOXPARAMS64(C.Structure):
    types = ['UINT', 'HWND', 'HINSTANCE', 'LPCWSTR', 'LPCWSTR', 'DWORD', 'LPCWSTR', 'DWORD_PTR', 'MSGBOXCALLBACK', 'DWORD']
    lookUps = {}
    _fields_ = [
        ('cbSize', C.c_uint32),
        ('hwndOwner', C.c_uint64),
        ('hInstance', C.c_uint64),
        ('lpszText', C.c_uint64),
        ('lpszCaption', C.c_uint64),
        ('dwStyle', C.c_uint32),
        ('lpszIcon', C.c_uint64),
        ('dwContextHelpId', C.c_uint64),
        ('lpfnMsgBoxCallback', C.c_uint64),
        ('dwLanguageId', C.c_uint32),
    ]


class MSGBOXPARAMSW(C.Structure):
    types = ['UINT', 'HWND', 'HINSTANCE', 'LPCWSTR', 'LPCWSTR', 'DWORD', 'LPCWSTR', 'DWORD_PTR', 'MSGBOXCALLBACK', 'DWORD']
    lookUps = {}
    _fields_ = [
        ("cbSize",             C.c_uint32),
        ("hwndOwner",          POINTER_32BIT),   
        ("hInstance",          POINTER_32BIT),
        ("lpszText",           POINTER_32BIT),
        ("lpszCaption",        POINTER_32BIT),
        ("dwStyle",            C.c_uint32),
        ("lpszIcon",           POINTER_32BIT),
        ("dwContextHelpId",    C.c_uint32),
        ("lpfnMsgBoxCallback", POINTER_32BIT),
        ("dwLanguageId",       C.c_uint32),
    ]

def get_MSGBOXPARAMSW(uc, address, em):
    kind = MSGBOXPARAMS64 if em.arch == 64 else MSGBOXPARAMS32
    return kind.from_buffer_copy(uc.mem_read(address, C.sizeof(kind)))



# Struct CREATEFILE2_EXTENDED_PARAMETERS
# Alias Names: _CREATEFILE2_EXTENDED_PARAMETERS
# Alias Pointer Names: PCREATEFILE2_EXTENDED_PARAMETERS, LPCREATEFILE2_EXTENDED_PARAMETERS

def get_CREATEFILE2_EXTENDED_PARAMETERS(uc: Uc, address: int, em: EMU):
    if em.arch == 32:
        return CREATEFILE2_EXTENDED_PARAMETERS.ARCH32.from_buffer_copy(uc.mem_read(address, sizeof(CREATEFILE2_EXTENDED_PARAMETERS.ARCH32)))
    else:
        return CREATEFILE2_EXTENDED_PARAMETERS.ARCH64.from_buffer_copy(uc.mem_read(address, sizeof(CREATEFILE2_EXTENDED_PARAMETERS.ARCH64)))

# Struct Aliases:
# get__CREATEFILE2_EXTENDED_PARAMETERS = get_CREATEFILE2_EXTENDED_PARAMETERS

# Struct Pointers:
PCREATEFILE2_EXTENDED_PARAMETERS_32BIT = POINTER_32BIT
PCREATEFILE2_EXTENDED_PARAMETERS_64BIT = POINTER_64BIT
LPCREATEFILE2_EXTENDED_PARAMETERS_32BIT = POINTER_32BIT
LPCREATEFILE2_EXTENDED_PARAMETERS_64BIT = POINTER_64BIT

class CREATEFILE2_EXTENDED_PARAMETERS:

    class ARCH32(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['DWORD', 'DWORD', 'DWORD', 'DWORD', 'LPSECURITY_ATTRIBUTES', 'HANDLE']
        lookUps = {} # need lookups

        # Struct Members
        dwSize: DWORD
        dwFileAttributes: DWORD
        dwFileFlags: DWORD
        dwSecurityQosFlags: DWORD
        lpSecurityAttributes: LPSECURITY_ATTRIBUTES_32BIT
        hTemplateFile: HANDLE_32BIT

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))

    class ARCH64(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['DWORD', 'DWORD', 'DWORD', 'DWORD', 'LPSECURITY_ATTRIBUTES', 'HANDLE']
        lookUps = {} # need lookups

        # Struct Members
        dwSize: DWORD
        dwFileAttributes: DWORD
        dwFileFlags: DWORD
        dwSecurityQosFlags: DWORD
        lpSecurityAttributes: LPSECURITY_ATTRIBUTES_64BIT
        hTemplateFile: HANDLE_64BIT

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))

# Pointer Param for COPYFILE2_EXTENDED_PARAMETERS
PCOPYFILE2_PROGRESS_ROUTINE_32BIT = POINTER_32BIT
PCOPYFILE2_PROGRESS_ROUTINE_64BIT = POINTER_64BIT

# Struct COPYFILE2_EXTENDED_PARAMETERS
# Alias Names: _COPYFILE2_EXTENDED_PARAMETERS
# Alias Pointer Names:

def get_COPYFILE2_EXTENDED_PARAMETERS(uc: Uc, address: int, em: EMU):
    if em.arch == 32:
        return COPYFILE2_EXTENDED_PARAMETERS.ARCH32.from_buffer_copy(uc.mem_read(address, sizeof(COPYFILE2_EXTENDED_PARAMETERS.ARCH32)))
    else:
        return COPYFILE2_EXTENDED_PARAMETERS.ARCH64.from_buffer_copy(uc.mem_read(address, sizeof(COPYFILE2_EXTENDED_PARAMETERS.ARCH64)))

# Struct Aliases:
# get__COPYFILE2_EXTENDED_PARAMETERS = get_COPYFILE2_EXTENDED_PARAMETERS

class COPYFILE2_EXTENDED_PARAMETERS:

    class ARCH32(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['DWORD', 'DWORD', 'BOOL', 'PCOPYFILE2_PROGRESS_ROUTINE', 'PVOID']
        lookUps = {} # Need Lookups

        # Struct Members
        dwSize: DWORD
        dwCopyFlags: DWORD
        pfCancel: BOOL
        pProgressRoutine: PCOPYFILE2_PROGRESS_ROUTINE_32BIT
        pvCallbackContext: PVOID_32BIT

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))

    class ARCH64(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['DWORD', 'DWORD', 'BOOL', 'PCOPYFILE2_PROGRESS_ROUTINE', 'PVOID']
        lookUps = {} # Need Lookups

        # Struct Members
        dwSize: DWORD
        dwCopyFlags: DWORD
        pfCancel: BOOL
        pProgressRoutine: PCOPYFILE2_PROGRESS_ROUTINE_64BIT
        pvCallbackContext: PVOID_64BIT

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))

# Struct INTERNET_BUFFERSA
# Alias Names: _INTERNET_BUFFERSA
# Alias Pointer Names: LPINTERNET_BUFFERSA

def get_INTERNET_BUFFERSA(uc: Uc, address: int, em: EMU):
    if em.arch == 32:
        return INTERNET_BUFFERSA.ARCH32.from_buffer_copy(uc.mem_read(address, sizeof(INTERNET_BUFFERSA.ARCH32)))
    else:
        return INTERNET_BUFFERSA.ARCH64.from_buffer_copy(uc.mem_read(address, sizeof(INTERNET_BUFFERSA.ARCH64)))

# Struct Aliases:
# get__INTERNET_BUFFERSA = get_INTERNET_BUFFERSA

# Struct Pointers:
LPINTERNET_BUFFERSA_32BIT = POINTER_32BIT
LPINTERNET_BUFFERSA_64BIT = POINTER_64BIT

class INTERNET_BUFFERSA:

    class ARCH32(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['DWORD', 'LPINTERNET_BUFFERSA', 'LPCSTR', 'DWORD', 'DWORD', 'LPVOID', 'DWORD', 'DWORD', 'DWORD', 'DWORD']
        lookUps = {}

        # Struct Members
        dwStructSize: DWORD
        Next: LPINTERNET_BUFFERSA_32BIT
        lpcszHeader: LPCSTR_32BIT
        dwHeadersLength: DWORD
        dwHeadersTotal: DWORD
        lpvBuffer: LPVOID_32BIT
        dwBufferLength: DWORD
        dwBufferTotal: DWORD
        dwOffsetLow: DWORD
        dwOffsetHigh: DWORD

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))

    class ARCH64(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['DWORD', 'LPINTERNET_BUFFERSA', 'LPCSTR', 'DWORD', 'DWORD', 'LPVOID', 'DWORD', 'DWORD', 'DWORD', 'DWORD']
        lookUps = {}

        # Struct Members
        dwStructSize: DWORD
        Next: LPINTERNET_BUFFERSA_64BIT
        lpcszHeader: LPCSTR_64BIT
        dwHeadersLength: DWORD
        dwHeadersTotal: DWORD
        lpvBuffer: LPVOID_64BIT
        dwBufferLength: DWORD
        dwBufferTotal: DWORD
        dwOffsetLow: DWORD
        dwOffsetHigh: DWORD

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))

# Struct INTERNET_BUFFERSW
# Alias Names: _INTERNET_BUFFERSW
# Alias Pointer Names: LPINTERNET_BUFFERSW

def get_INTERNET_BUFFERSW(uc: Uc, address: int, em: EMU):
    if em.arch == 32:
        return INTERNET_BUFFERSW.ARCH32.from_buffer_copy(uc.mem_read(address, sizeof(INTERNET_BUFFERSW.ARCH32)))
    else:
        return INTERNET_BUFFERSW.ARCH64.from_buffer_copy(uc.mem_read(address, sizeof(INTERNET_BUFFERSW.ARCH64)))

# Struct Aliases:
# get__INTERNET_BUFFERSW = get_INTERNET_BUFFERSW

# Struct Pointers:
LPINTERNET_BUFFERSW_32BIT = POINTER_32BIT
LPINTERNET_BUFFERSW_64BIT = POINTER_64BIT

class INTERNET_BUFFERSW:

    class ARCH32(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['DWORD', 'LPINTERNET_BUFFERSW', 'LPCWSTR', 'DWORD', 'DWORD', 'LPVOID', 'DWORD', 'DWORD', 'DWORD', 'DWORD']
        lookUps = {}

        # Struct Members
        dwStructSize: DWORD
        Next: LPINTERNET_BUFFERSW_32BIT
        lpcszHeader: LPCWSTR_32BIT
        dwHeadersLength: DWORD
        dwHeadersTotal: DWORD
        lpvBuffer: LPVOID_32BIT
        dwBufferLength: DWORD
        dwBufferTotal: DWORD
        dwOffsetLow: DWORD
        dwOffsetHigh: DWORD

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))

    class ARCH64(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['DWORD', 'LPINTERNET_BUFFERSW', 'LPCWSTR', 'DWORD', 'DWORD', 'LPVOID', 'DWORD', 'DWORD', 'DWORD', 'DWORD']
        lookUps = {}

        # Struct Members
        dwStructSize: DWORD
        Next: LPINTERNET_BUFFERSW_64BIT
        lpcszHeader: LPCWSTR_64BIT
        dwHeadersLength: DWORD
        dwHeadersTotal: DWORD
        lpvBuffer: LPVOID_64BIT
        dwBufferLength: DWORD
        dwBufferTotal: DWORD
        dwOffsetLow: DWORD
        dwOffsetHigh: DWORD

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))

# Struct MEMORY_PRIORITY_INFORMATION
# Alias Names: _MEMORY_PRIORITY_INFORMATION
# Alias Pointer Names: PMEMORY_PRIORITY_INFORMATION

def get_MEMORY_PRIORITY_INFORMATION(uc: Uc, address: int, em: EMU):
    return MEMORY_PRIORITY_INFORMATION.from_buffer_copy(uc.mem_read(address, sizeof(MEMORY_PRIORITY_INFORMATION)))

# Struct Aliases:
# get__MEMORY_PRIORITY_INFORMATION = get_MEMORY_PRIORITY_INFORMATION

# Struct Pointers:
PMEMORY_PRIORITY_INFORMATION_32BIT = POINTER_32BIT
PMEMORY_PRIORITY_INFORMATION_64BIT = POINTER_64BIT

class MEMORY_PRIORITY_INFORMATION(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
    types = ['ULONG']
    lookUps = {0: ReverseLookUps.Thread.MEMORY_PRIORITY}

    # Struct Members
    MemoryPriority: ULONG

    def writeToMemory(self, uc: Uc, address: int):
        uc.mem_write(address, bytes(self))

# Struct LUID
# Alias Names: _LUID
# Alias Pointer Names: PLUID

def get_LUID(uc: Uc, address: int, em: EMU):
    return LUID.from_buffer_copy(uc.mem_read(address, sizeof(LUID)))

# Struct Aliases:
# get__LUID = get_LUID

# Struct Pointers:
PLUID_32BIT = POINTER_32BIT
PLUID_64BIT = POINTER_64BIT

class LUID(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
    types = ['DWORD', 'LONG']
    lookUps = {}

    # Struct Members
    LowPart: DWORD
    HighPart: LONG

    def writeToMemory(self, uc: Uc, address: int):
        uc.mem_write(address, bytes(self))

# Struct LUID_AND_ATTRIBUTES
# Alias Names: _LUID_AND_ATTRIBUTES
# Alias Pointer Names: PLUID_AND_ATTRIBUTES

def get_LUID_AND_ATTRIBUTES(uc: Uc, address: int, em: EMU):
    return LUID_AND_ATTRIBUTES.from_buffer_copy(uc.mem_read(address, sizeof(LUID_AND_ATTRIBUTES)))

# Struct Aliases:
# get__LUID_AND_ATTRIBUTES = get_LUID_AND_ATTRIBUTES

# Struct Pointers:
PLUID_AND_ATTRIBUTES_32BIT = POINTER_32BIT
PLUID_AND_ATTRIBUTES_64BIT = POINTER_64BIT

class LUID_AND_ATTRIBUTES(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
    types = ['LUID', 'DWORD']
    lookUps = {}

    # Struct Members
    Luid: LUID
    Attributes: DWORD

    def writeToMemory(self, uc: Uc, address: int):
        uc.mem_write(address, bytes(self))

# Struct TOKEN_PRIVILEGES
# Alias Names: _TOKEN_PRIVILEGES
# Alias Pointer Names: PTOKEN_PRIVILEGES

def get_TOKEN_PRIVILEGES(uc: Uc, address: int, em: EMU):
    return TOKEN_PRIVILEGES.from_buffer_copy(uc.mem_read(address, sizeof(TOKEN_PRIVILEGES)))

# Struct Aliases:
# get__TOKEN_PRIVILEGES = get_TOKEN_PRIVILEGES

# Struct Pointers:
PTOKEN_PRIVILEGES_32BIT = POINTER_32BIT
PTOKEN_PRIVILEGES_64BIT = POINTER_64BIT

class TOKEN_PRIVILEGES(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
    types = ['DWORD', 'LUID_AND_ATTRIBUTES']
    lookUps = {}

    ANYSIZE_ARRAY = 1 # Need to look into how to create this

    # Struct Members
    PrivilegeCount: DWORD
    Privileges: LUID_AND_ATTRIBUTES * ANYSIZE_ARRAY

    def writeToMemory(self, uc: Uc, address: int):
        uc.mem_write(address, bytes(self))


class SID_IDENTIFIER_AUTHORITY(UcStructure, metaclass=StructFieldsFromTypeHints):
    types = ['BYTE']
    lookUps = {}

    Value: UBYTE * 6


def SID(subAuthCount: int):
    class SID(UcStructure, metaclass=StructFieldsFromTypeHints):
        types = ['BYTE', 'BYTE', 'SID_IDENTIFIER_AUTHORITY', 'DWORD']
        lookUps = {}

        Revision: UBYTE
        SubAuthorityCount: UBYTE
        IdentifierAuthority: SID_IDENTIFIER_AUTHORITY
        SubAuthority: DWORD * subAuthCount

        def __str__(self):
            idAuth = int.from_bytes(bytes(self.IdentifierAuthority), 'little')
            subAuths = '-'.join(map(str, self.SubAuthority[:]))
            return f"S-{self.Revision}-{idAuth}-{subAuths}"

    return SID

def _sid_from_string(string: str):
    if not string.startswith("S-"):
        raise ValueError("SIDs must start with \"S-\"")

    string = string.removeprefix("S-")

    revision, identifier, *subauthorities = map(int, string.split("-"))

    subAuthCount = len(subauthorities)

    sid = SID(subAuthCount)(
        Revision=revision,
        SubAuthorityCount=subAuthCount,
        IdentifierAuthority=SID_IDENTIFIER_AUTHORITY.from_buffer_copy(identifier.to_bytes(6, 'little')),
        SubAuthority=(DWORD * subAuthCount)(*subauthorities)
    )

    return sid

SID.from_string = _sid_from_string
del _sid_from_string

PSID = POINTER

class SID_AND_ATTRIBUTES(VersionedStructure):
    Sid:        PSID
    Attributes: DWORD


class TOKEN_USER(VersionedStructure):
    User: SID_AND_ATTRIBUTES

def TOKEN_GROUPS(groupCount: int):
    class TOKEN_GROUPS(VersionedStructure):
        GroupCount: DWORD
        Groups:     SID_AND_ATTRIBUTES * groupCount = FieldProperties(typename="SID_AND_ATTRIBUTES")

    return TOKEN_GROUPS



# Struct INTERNET_CACHE_ENTRY_INFOA
# Alias Names: _INTERNET_CACHE_ENTRY_INFOA
# Alias Pointer Names: LPINTERNET_CACHE_ENTRY_INFOA

def get_INTERNET_BUFFERSW(uc: Uc, address: int, em: EMU):
    if em.arch == 32:
        return INTERNET_BUFFERSW.ARCH32.from_buffer_copy(uc.mem_read(address, sizeof(INTERNET_BUFFERSW.ARCH32)))
    else:
        return INTERNET_BUFFERSW.ARCH64.from_buffer_copy(uc.mem_read(address, sizeof(INTERNET_BUFFERSW.ARCH64)))

# Struct Aliases:
# get__INTERNET_CACHE_ENTRY_INFOA = get_INTERNET_CACHE_ENTRY_INFOA

# Struct Pointers:
LPINTERNET_CACHE_ENTRY_INFOA_32BIT = POINTER_32BIT
LPINTERNET_CACHE_ENTRY_INFOA_64BIT = POINTER_64BIT

class INTERNET_CACHE_ENTRY_INFOA_Helpers:
    class union(LittleEndianUnion, metaclass=UnionFieldsFromTypeHints):
        type = ['DWORD', 'DWORD']
        lookUps = {}

        dwReserved: DWORD
        dwExemptDelta: DWORD

class INTERNET_CACHE_ENTRY_INFOA:

    class ARCH32(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['DWORD', 'LPSTR', 'LPSTR', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'FILETIME', 'FILETIME', 'FILETIME', 'FILETIME', 'LPSTR', 'DWORD', 'LPSTR', 'union']
        lookUps = {}

        # Struct Members
        dwStructSize: DWORD
        lpszSourceUrlName: LPSTR_32BIT
        lpszLocalFileName: LPSTR_32BIT
        CacheEntryType: DWORD
        dwUseCount: DWORD
        dwHitRate: DWORD
        dwSizeLow: DWORD
        dwSizeHigh: DWORD
        LastModifiedTime: FILETIME
        ExpireTime: FILETIME
        LastAccessTime: FILETIME
        LastSyncTime: FILETIME
        lpHeaderInfo: LPSTR_32BIT
        dwHeaderInfoSize: DWORD
        lpszFileExtension: LPSTR_32BIT
        DUMMYUNIONNAME:  INTERNET_CACHE_ENTRY_INFOA_Helpers.union

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))


# Struct IO_STATUS_BLOCK
# Alias Names: 
# Alias Pointer Names: 

def get_IO_STATUS_BLOCK(uc: Uc, address: int, em: EMU):
    if em.arch == 32:
        return IO_STATUS_BLOCK.ARCH32.from_buffer_copy(uc.mem_read(address, sizeof(IO_STATUS_BLOCK.ARCH32)))
    else:
        return IO_STATUS_BLOCK.ARCH64.from_buffer_copy(uc.mem_read(address, sizeof(IO_STATUS_BLOCK.ARCH64)))

# Struct Aliases:
# get__INTERNET_BUFFERSA = get_INTERNET_BUFFERSA

# Struct Pointers:
PIO_STATUS_BLOCK_32BIT = POINTER_32BIT
PIO_STATUS_BLOCK_64BIT = POINTER_64BIT

class IO_STATUS_BLOCK_Helpers:
    # Sub Structures/Unions
    class Union_32BIT(LittleEndianUnion, metaclass=UnionFieldsFromTypeHints):
        types = ['NTSTATUS', 'PVOID']
        lookUps = {}

        # Union Members
        Status: LONG
        Pointer: PVOID_32BIT

    class Union_64BIT(LittleEndianUnion, metaclass=UnionFieldsFromTypeHints):
        types = ['NTSTATUS', 'PVOID']
        lookUps = {}

        # Union Members
        Status: LONG
        Pointer: PVOID_64BIT

class IO_STATUS_BLOCK:

    class ARCH32(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['union', 'ULONG_PTR']
        lookUps = {}

        # Struct Members
        DUMMYUNIONNAME: IO_STATUS_BLOCK_Helpers.Union_32BIT
        Information: ULONG_PTR_32BIT

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))

    class ARCH64(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['union', 'ULONG_PTR']
        lookUps = {}

        # Struct Members
        DUMMYUNIONNAME: IO_STATUS_BLOCK_Helpers.Union_64BIT
        Information: ULONG_PTR_64BIT

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))

# Struct INTERNET_CACHE_ENTRY_INFOW
# Alias Names: _INTERNET_CACHE_ENTRY_INFOW
# Alias Pointer Names: LPINTERNET_CACHE_ENTRY_INFOW

def get_INTERNET_CACHE_ENTRY_INFOW(uc: Uc, address: int, em: EMU):
    if em.arch == 32:
        return INTERNET_CACHE_ENTRY_INFOW.ARCH32.from_buffer_copy(uc.mem_read(address, sizeof(INTERNET_CACHE_ENTRY_INFOW.ARCH32)))

    else:
        return INTERNET_CACHE_ENTRY_INFOW.ARCH64.from_buffer_copy(uc.mem_read(address, sizeof(INTERNET_CACHE_ENTRY_INFOW.ARCH64)))


# Struct Aliases:
# get__INTERNET_CACHE_ENTRY_INFOW = get_INTERNET_CACHE_ENTRY_INFOW

# Struct Pointers:
LPINTERNET_CACHE_ENTRY_INFOW_32BIT = POINTER_32BIT
LPINTERNET_CACHE_ENTRY_INFOW_64BIT = POINTER_64BIT

class INTERNET_CACHE_ENTRY_INFOW_Helpers:
    class union(LittleEndianUnion, metaclass=UnionFieldsFromTypeHints):
        types = ['DWORD', 'DWORD']
        lookUps = {}

        # Union Members
        dwReserved: DWORD
        dwExemptDelta: DWORD

class INTERNET_CACHE_ENTRY_INFOW:

    class ARCH32(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['DWORD', 'LPWSTR', 'LPWSTR', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'FILETIME', 'FILETIME', 'FILETIME', 'FILETIME', 'LPWSTR', 'DWORD', 'LPWSTR', 'union']
        lookUps = {}

        # Struct Members
        # Struct Members
        dwStructSize: DWORD
        lpszSourceUrlName: LPWSTR_32BIT
        lpszLocalFileName: LPWSTR_32BIT
        CacheEntryType: DWORD
        dwUseCount: DWORD
        dwHitRate: DWORD
        dwSizeLow: DWORD
        dwSizeHigh: DWORD
        LastModifiedTime: FILETIME
        ExpireTime: FILETIME
        LastAccessTime: FILETIME
        LastSyncTime: FILETIME
        lpHeaderInfo: LPWSTR_32BIT
        dwHeaderInfoSize: DWORD
        lpszFileExtension: LPWSTR_32BIT
        union1: INTERNET_CACHE_ENTRY_INFOW_Helpers.union

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))

    class ARCH64(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['DWORD', 'LPWSTR', 'LPWSTR', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'FILETIME', 'FILETIME', 'FILETIME', 'FILETIME', 'LPWSTR', 'DWORD', 'LPWSTR', 'union']
        lookUps = {}

        # Struct Members
        # Struct Members
        dwStructSize: DWORD
        lpszSourceUrlName: LPWSTR_64BIT
        lpszLocalFileName: LPWSTR_64BIT
        CacheEntryType: DWORD
        dwUseCount: DWORD
        dwHitRate: DWORD
        dwSizeLow: DWORD
        dwSizeHigh: DWORD
        LastModifiedTime: FILETIME
        ExpireTime: FILETIME
        LastAccessTime: FILETIME
        LastSyncTime: FILETIME
        lpHeaderInfo: LPWSTR_64BIT
        dwHeaderInfoSize: DWORD
        lpszFileExtension: LPWSTR_64BIT
        DUMMYUNIONNAME: INTERNET_CACHE_ENTRY_INFOW_Helpers.union

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))

# Struct CLIENT_ID
# Alias Names: _CLIENT_ID
# Alias Pointer Names: PCLIENT_ID 

def get_CLIENT_ID(uc: Uc, address: int, em: EMU):
    if em.arch == 32:
        return CLIENT_ID.ARCH32.from_buffer_copy(uc.mem_read(address, sizeof(CLIENT_ID.ARCH32)))

    else:
        return CLIENT_ID.ARCH64.from_buffer_copy(uc.mem_read(address, sizeof(CLIENT_ID.ARCH64)))

# Struct Aliases:
# get__LUID = get_LUID

# Struct Pointers:
PCLIENT_ID_32BIT = POINTER_32BIT
PCLIENT_ID_64BIT = POINTER_64BIT

class CLIENT_ID(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):

    class ARCH32(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['HANDLE', 'HANDLE']
        lookUps = {}

        # Struct Members
        UniqueProcess: HANDLE_32BIT
        UniqueThread: HANDLE_32BIT

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))

    class ARCH64(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['HANDLE', 'HANDLE']
        lookUps = {}

        # Struct Members
        UniqueProcess: HANDLE_64BIT
        UniqueThread: HANDLE_64BIT

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))    

# Struct MIB_IPNETROW
# Alias Names: _MIB_IPNETROW
# Alias Pointer Names: PMIB_IPNETROW

def get_MIB_IPNETROW(uc: Uc, address: int, em: EMU):
    return MIB_IPNETROW.from_buffer_copy(uc.mem_read(address, sizeof(MIB_IPNETROW)))

# Struct Aliases:
# get__MIB_IPNETROW_LH = get_MIB_IPNETROW_LH

# Struct Pointers:
PMIB_IPNETROW_32BIT = POINTER_32BIT
PMIB_IPNETROW_64BIT = POINTER_64BIT

class MIB_IPNETROW_Helpers:
    class union(LittleEndianUnion, metaclass=UnionFieldsFromTypeHints):
        types = ['DWORD', 'MIB_IPNET_TYPE']
        lookUps = {0: ReverseLookUps.IPNET.TYPE, 1: ReverseLookUps.IPNET.TYPE}

        dwType: DWORD
        Type: DWORD

class MIB_IPNETROW(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
    types = ['IF_INDEX', 'DWORD', 'UCHAR', 'DWORD', 'union']
    lookUps = {}

    MAXLEN_PHYSADDR = 8

    # Struct Members
    dwIndex: DWORD
    dwPhysAddrLen: DWORD
    bPhysAddr: UCHAR * MAXLEN_PHYSADDR
    dwAddr: DWORD
    DUMMYUNION: MIB_IPNETROW_Helpers.union

    def writeToMemory(self, uc: Uc, address: int):
        uc.mem_write(address, bytes(self))

# Struct MIB_IPNETTABLE
# Alias Names: _MIB_IPNETTABLE
# Alias Pointer Names: PMIB_IPNETTABLE

def get_MIB_IPNETTABLE(uc: Uc, address: int, em: EMU):
    return MIB_IPNETTABLE.from_buffer_copy(uc.mem_read(address, sizeof(MIB_IPNETTABLE)))

# Struct Aliases:
# get__MIB_IPNETTABLE = get_MIB_IPNETTABLE

# Struct Pointers:
PMIB_IPNETTABLE_32BIT = POINTER_32BIT
PMIB_IPNETTABLE_64BIT = POINTER_64BIT

class MIB_IPNETTABLE(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
    types = ['DWORD', 'MIB_IPNETROW']
    lookUps = {}

    ANY_SIZE = 1

    # Struct Members
    dwNumEntries: DWORD
    table: MIB_IPNETROW * ANY_SIZE

    def writeToMemory(self, uc: Uc, address: int):
        uc.mem_write(address, bytes(self))

# Struct APP_MEMORY_INFORMATION
# Alias Names: _APP_MEMORY_INFORMATION
# Alias Pointer Names: PAPP_MEMORY_INFORMATION

def get_APP_MEMORY_INFORMATION(uc: Uc, address: int, em: EMU):
    return APP_MEMORY_INFORMATION.from_buffer_copy(uc.mem_read(address, sizeof(APP_MEMORY_INFORMATION)))

# Struct Aliases:
# get__APP_MEMORY_INFORMATION = get_APP_MEMORY_INFORMATION

# Struct Pointers:
PAPP_MEMORY_INFORMATION_32BIT = POINTER_32BIT
PAPP_MEMORY_INFORMATION_64BIT = POINTER_64BIT

class APP_MEMORY_INFORMATION(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
    types = ['ULONG64', 'ULONG64', 'ULONG64', 'ULONG64']
    lookUps = {}

    # Struct Members
    AvailableCommit: ULONG64
    PrivateCommitUsage: ULONG64
    PeakPrivateCommitUsage: ULONG64
    TotalCommitUsage: ULONG64

    def writeToMemory(self, uc: Uc, address: int):
        uc.mem_write(address, bytes(self))


# Struct MEMORY_BASIC_INFORMATION
# Alias Names: _MEMORY_BASIC_INFORMATION
# Alias Pointer Names: PMEMORY_BASIC_INFORMATION

def get_MEMORY_BASIC_INFORMATION(uc: Uc, address: int, em: EMU):
    if em.arch == 32:
        return MEMORY_BASIC_INFORMATION.ARCH32.from_buffer_copy(uc.mem_read(address, sizeof(MEMORY_BASIC_INFORMATION.ARCH32)))
    else:
        return MEMORY_BASIC_INFORMATION.ARCH64.from_buffer_copy(uc.mem_read(address, sizeof(MEMORY_BASIC_INFORMATION.ARCH64)))

# Struct Aliases:
# get__MEMORY_BASIC_INFORMATION = get_MEMORY_BASIC_INFORMATION

# Struct Pointers:
PMEMORY_BASIC_INFORMATION_32BIT = POINTER_32BIT
PMEMORY_BASIC_INFORMATION_64BIT = POINTER_64BIT


class MEMORY_BASIC_INFORMATION:
    class ARCH32(UcStructure, metaclass=StructFieldsFromTypeHints):
        _pack_ = 4
        class State(ReverseLookUpEnum):
            MEM_COMMIT = 0x1000
            MEM_RESERVE = 0x2000
            MEM_FREE = 0x10000
        class Type(ReverseLookUpEnum):
            MEM_PRIVATE = 0x20000
            MEM_MAPPED = 0x40000
            MEM_IMAGE = 0x1000000
        types = ['PVOID', 'PVOID', 'DWORD', 'SIZE_T', 'DWORD', 'DWORD', 'DWORD']
        lookUps = {2: ReverseLookUps.flProtect, 4: State, 5: ReverseLookUps.flProtect, 6: Type}
        BaseAddress: PVOID_32BIT
        AllocationBase: PVOID_32BIT
        AllocationProtect: DWORD
        RegionSize: SIZE_T_32BIT
        State: DWORD
        Protect: DWORD
        Type: DWORD
        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))

    class ARCH64(UcStructure, metaclass=StructFieldsFromTypeHints):
        _pack_ = 8
        class State(ReverseLookUpEnum):
            MEM_COMMIT = 0x1000
            MEM_RESERVE = 0x2000
            MEM_FREE = 0x10000
        class Type(ReverseLookUpEnum):
            MEM_PRIVATE = 0x20000
            MEM_MAPPED = 0x40000
            MEM_IMAGE = 0x1000000
        types = ['PVOID', 'PVOID', 'DWORD', 'WORD', 'SIZE_T', 'DWORD', 'DWORD', 'DWORD']
        lookUps = {2: ReverseLookUps.flProtect, 5: State, 6: ReverseLookUps.flProtect, 7: Type}
        BaseAddress: PVOID_64BIT
        AllocationBase: PVOID_64BIT
        AllocationProtect: DWORD
        PartitionId: WORD
        RegionSize: SIZE_T_64BIT
        State: DWORD
        Protect: DWORD
        Type: DWORD
        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))


# Struct CREATESTRUCTA
# Alias Names: CREATESTRUCTA
# Alias Pointer Names: LPCREATESTRUCTA

def get_CREATESTRUCTA(uc: Uc, address: int, em: EMU):
    if em.arch == 32:
        return CREATESTRUCTA.ARCH32.from_buffer_copy(uc.mem_read(address, sizeof(CREATESTRUCTA.ARCH32)))
    else:
        return CREATESTRUCTA.ARCH64.from_buffer_copy(uc.mem_read(address, sizeof(CREATESTRUCTA.ARCH64)))

# Struct Aliases:
# get_CREATESTRUCTA = get_tagCREATESTRUCTA

# Struct Pointers:
LPCREATESTRUCTA_32BIT = POINTER_32BIT
LPCREATESTRUCTA_64BIT = POINTER_64BIT

class CREATESTRUCTA:

    class ARCH32(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['LPVOID', 'HINSTANCE', 'HMENU', 'HWND', 'int', 'int', 'int', 'int', 'LONG', 'LPCSTR', 'LPCSTR', 'DWORD']
        lookUps = {}

        # Struct Members
        lpCreateParams: LPVOID_32BIT
        hInstance: HINSTANCE_32BIT
        hMenu: HMENU_32BIT
        hwndParent: HWND_32BIT
        cy: INT
        cx: INT
        y: INT
        x: INT
        style: LONG
        lpszName: LPCSTR_32BIT
        lpszClass: LPCSTR_32BIT
        dwExStyle: DWORD

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))

    class ARCH64(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['LPVOID', 'HINSTANCE', 'HMENU', 'HWND', 'int', 'int', 'int', 'int', 'LONG', 'LPCSTR', 'LPCSTR', 'DWORD']
        lookUps = {}

        # Struct Members
        lpCreateParams: LPVOID_64BIT
        hInstance: HINSTANCE_64BIT
        hMenu: HMENU_64BIT
        hwndParent: HWND_64BIT
        cy: INT
        cx: INT
        y: INT
        x: INT
        style: LONG
        lpszName: LPCSTR_64BIT
        lpszClass: LPCSTR_64BIT
        dwExStyle: DWORD

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))

# Struct KEY_BASIC_INFORMATION
# Alias Names: _KEY_BASIC_INFORMATION
# Alias Pointer Names: PKEY_BASIC_INFORMATION

def get_KEY_BASIC_INFORMATION(uc: Uc, address: int, em: EMU):
    return KEY_BASIC_INFORMATION.from_buffer_copy(uc.mem_read(address, sizeof(KEY_BASIC_INFORMATION)))

# Struct Aliases:
# get__KEY_BASIC_INFORMATION = get_KEY_BASIC_INFORMATION

# Struct Pointers:
PKEY_BASIC_INFORMATION_32BIT = POINTER_32BIT
PKEY_BASIC_INFORMATION_64BIT = POINTER_64BIT

class KEY_BASIC_INFORMATION(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
    types = ['LARGE_INTEGER', 'ULONG', 'ULONG', 'WCHAR']
    lookUps = {}

    # Struct Members
    LastWriteTime: LARGE_INTEGER
    TitleIndex: ULONG
    NameLength: ULONG
    Name: WCHAR * 1

    def writeToMemory(self, uc: Uc, address: int):
        uc.mem_write(address, bytes(self))


# Struct KEY_NODE_INFORMATION
# Alias Names: _KEY_NODE_INFORMATION
# Alias Pointer Names: PKEY_NODE_INFORMATION

def get_KEY_NODE_INFORMATION(uc: Uc, address: int, em: EMU):
    return KEY_NODE_INFORMATION.from_buffer_copy(uc.mem_read(address, sizeof(KEY_NODE_INFORMATION)))

# Struct Aliases:
# get__KEY_NODE_INFORMATION = get_KEY_NODE_INFORMATION

# Struct Pointers:
PKEY_NODE_INFORMATION_32BIT = POINTER_32BIT
PKEY_NODE_INFORMATION_64BIT = POINTER_64BIT

class KEY_NODE_INFORMATION(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
    types = ['LARGE_INTEGER', 'ULONG', 'ULONG', 'ULONG', 'ULONG', 'WCHAR']
    lookUps = {}

    # Struct Members
    LastWriteTime: LARGE_INTEGER
    TitleIndex: ULONG
    ClassOffset: ULONG
    ClassLength: ULONG
    NameLength: ULONG
    Name: WCHAR * 1

    def writeToMemory(self, uc: Uc, address: int):
        uc.mem_write(address, bytes(self))

# Struct KEY_CACHED_INFORMATION
# Alias Names: _KEY_CACHED_INFORMATION
# Alias Pointer Names: PKEY_CACHED_INFORMATION

def get_KEY_CACHED_INFORMATION(uc: Uc, address: int, em: EMU):
    return KEY_CACHED_INFORMATION.from_buffer_copy(uc.mem_read(address, sizeof(KEY_CACHED_INFORMATION)))

# Struct Aliases:
# get__KEY_CACHED_INFORMATION = get_KEY_CACHED_INFORMATION

# Struct Pointers:
PKEY_CACHED_INFORMATION_32BIT = POINTER_32BIT
PKEY_CACHED_INFORMATION_64BIT = POINTER_64BIT

class KEY_CACHED_INFORMATION(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
    types = ['LARGE_INTEGER', 'ULONG', 'ULONG', 'ULONG', 'ULONG', 'ULONG', 'ULONG', 'ULONG']
    lookUps = {}

    # Struct Members
    LastWriteTime: LARGE_INTEGER
    TitleIndex: ULONG
    SubKeys: ULONG
    MaxNameLen: ULONG
    Values: ULONG
    MaxValueNameLen: ULONG
    MaxValueDataLen: ULONG
    NameLength: ULONG

    def writeToMemory(self, uc: Uc, address: int):
        uc.mem_write(address, bytes(self))

# Struct KEY_NAME_INFORMATION
# Alias Names: _KEY_NAME_INFORMATION
# Alias Pointer Names: PKEY_NAME_INFORMATION

def get_KEY_NAME_INFORMATION(uc: Uc, address: int, em: EMU):
    return KEY_NAME_INFORMATION.from_buffer_copy(uc.mem_read(address, sizeof(KEY_NAME_INFORMATION)))

# Struct Aliases:
# get__KEY_NAME_INFORMATION = get_KEY_NAME_INFORMATION

# Struct Pointers:
PKEY_NAME_INFORMATION_32BIT = POINTER_32BIT
PKEY_NAME_INFORMATION_64BIT = POINTER_64BIT

class KEY_NAME_INFORMATION(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
    types = ['ULONG', 'WCHAR']
    lookUps = {}

    # Struct Members
    NameLength: ULONG
    Name: WCHAR * 1

    def writeToMemory(self, uc: Uc, address: int):
        uc.mem_write(address, bytes(self))

# Struct KEY_FULL_INFORMATION
# Alias Names: _KEY_FULL_INFORMATION
# Alias Pointer Names: PKEY_FULL_INFORMATION

def get_KEY_FULL_INFORMATION(uc: Uc, address: int, em: EMU):
    return KEY_FULL_INFORMATION.from_buffer_copy(uc.mem_read(address, sizeof(KEY_FULL_INFORMATION)))

# Struct Aliases:
# get__KEY_FULL_INFORMATION = get_KEY_FULL_INFORMATION

# Struct Pointers:
PKEY_FULL_INFORMATION_32BIT = POINTER_32BIT
PKEY_FULL_INFORMATION_64BIT = POINTER_64BIT

class KEY_FULL_INFORMATION(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
    types = ['LARGE_INTEGER', 'ULONG', 'ULONG', 'ULONG', 'ULONG', 'ULONG', 'ULONG', 'ULONG', 'ULONG', 'ULONG', 'WCHAR']
    lookUps = {}

    # Struct Members
    LastWriteTime: LARGE_INTEGER
    TitleIndex: ULONG
    ClassOffset: ULONG
    ClassLength: ULONG
    SubKeys: ULONG
    MaxNameLen: ULONG
    MaxClassLen: ULONG
    Values: ULONG
    MaxValueNameLen: ULONG
    MaxValueDataLen: ULONG
    Class: WCHAR * 1

    def writeToMemory(self, uc: Uc, address: int):
        uc.mem_write(address, bytes(self))

# Struct tagMSG
# Alias Names: MSG, NPMSG
# Alias Pointer Names: PMSG, LPMSG

def get_tagMSG(uc: Uc, address: int, em):
    if em.arch == 32:
        return tagMSG.ARCH32.from_buffer_copy(uc.mem_read(address, sizeof(tagMSG.ARCH32)))
    else:
        return tagMSG.ARCH64.from_buffer_copy(uc.mem_read(address, sizeof(tagMSG.ARCH64)))

# Struct Aliases:
# get_MSG = get_tagMSG
# get_NPMSG = get_tagMSG

# Struct Pointers:
PMSG_32BIT = POINTER_32BIT
PMSG_64BIT = POINTER_64BIT
LPMSG_32BIT = POINTER_32BIT
LPMSG_64BIT = POINTER_64BIT

class tagMSG:

    class ARCH32(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['HWND', 'UINT', 'WPARAM', 'LPARAM', 'DWORD', 'POINT', 'DWORD']
        lookUps = {}

        # Struct Members
        hwnd: HWND_32BIT
        message: UINT
        wParam: WPARAM_32BIT
        lParam: LPARAM_32BIT
        time: DWORD
        pt: POINT
        lPrivate: DWORD

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))

    class ARCH64(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
        types = ['HWND', 'UINT', 'WPARAM', 'LPARAM', 'DWORD', 'POINT', 'DWORD']
        lookUps = {}

        # Struct Members
        hwnd: HWND_64BIT
        message: UINT
        wParam: WPARAM_64BIT
        lParam: LPARAM_64BIT
        time: DWORD
        pt: POINT
        lPrivate: DWORD

        def writeToMemory(self, uc: Uc, address: int):
            uc.mem_write(address, bytes(self))


# Struct KEY_VIRTUALIZATION_INFORMATION
# Alias Names: _KEY_VIRTUALIZATION_INFORMATION
# Alias Pointer Names: PKEY_VIRTUALIZATION_INFORMATION

def get_KEY_VIRTUALIZATION_INFORMATION(uc: Uc, address: int, em: EMU):
    return KEY_VIRTUALIZATION_INFORMATION.from_buffer_copy(uc.mem_read(address, sizeof(KEY_VIRTUALIZATION_INFORMATION)))

# Struct Aliases:
# get__KEY_VIRTUALIZATION_INFORMATION = get_KEY_VIRTUALIZATION_INFORMATION

# Struct Pointers:
PKEY_VIRTUALIZATION_INFORMATION_32BIT = POINTER_32BIT
PKEY_VIRTUALIZATION_INFORMATION_64BIT = POINTER_64BIT

class KEY_VIRTUALIZATION_INFORMATION(LittleEndianStructure):
    types = ['ULONG', 'ULONG', 'ULONG', 'ULONG', 'ULONG', 'ULONG']
    lookUps = {}

    __annotations__ = {'VirtualizationCandidate': ULONG, 'VirtualizationEnabled': ULONG, 'VirtualTarget': ULONG, 'VirtualStore': ULONG, 'VirtualSource': ULONG, 'Reserved': ULONG}

    # Struct Members Uses Mask
    _fields_ = [
        ('VirtualizationCandidate', ULONG, 1),
        ('VirtualizationEnabled', ULONG, 1),
        ('VirtualTarget', ULONG, 1),
        ('VirtualStore', ULONG, 1),
        ('VirtualSource', ULONG, 1),
        ('Reserved', ULONG, 27),
    ]

    def writeToMemory(self, uc: Uc, address: int):
        uc.mem_write(address, bytes(self))

# Struct KEY_VALUE_PARTIAL_INFORMATION
# Alias Names: _KEY_VALUE_PARTIAL_INFORMATION
# Alias Pointer Names: PKEY_VALUE_PARTIAL_INFORMATION

def get_KEY_VALUE_PARTIAL_INFORMATION(uc: Uc, address: int, em: EMU):
    return KEY_VALUE_PARTIAL_INFORMATION.from_buffer_copy(uc.mem_read(address, sizeof(KEY_VALUE_PARTIAL_INFORMATION)))

# Struct Aliases:
# get__KEY_VALUE_PARTIAL_INFORMATION = get_KEY_VALUE_PARTIAL_INFORMATION

# Struct Pointers:
PKEY_VALUE_PARTIAL_INFORMATION_32BIT = POINTER_32BIT
PKEY_VALUE_PARTIAL_INFORMATION_64BIT = POINTER_64BIT

class KEY_VALUE_PARTIAL_INFORMATION(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
    types = ['ULONG', 'ULONG', 'ULONG', 'UCHAR']
    lookUps = {}

    # Struct Members
    TitleIndex: ULONG
    Type: ULONG
    DataLength: ULONG
    Data: UCHAR * 1

    def writeToMemory(self, uc: Uc, address: int):
        uc.mem_write(address, bytes(self))

# Struct KEY_VALUE_FULL_INFORMATION
# Alias Names: _KEY_VALUE_FULL_INFORMATION
# Alias Pointer Names: PKEY_VALUE_FULL_INFORMATION

def get_KEY_VALUE_FULL_INFORMATION(uc: Uc, address: int, em: EMU):
    return KEY_VALUE_FULL_INFORMATION.from_buffer_copy(uc.mem_read(address, sizeof(KEY_VALUE_FULL_INFORMATION)))

# Struct Aliases:
# get__KEY_VALUE_FULL_INFORMATION = get_KEY_VALUE_FULL_INFORMATION

# Struct Pointers:
PKEY_VALUE_FULL_INFORMATION_32BIT = POINTER_32BIT
PKEY_VALUE_FULL_INFORMATION_64BIT = POINTER_64BIT

class KEY_VALUE_FULL_INFORMATION(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
    types = ['ULONG', 'ULONG', 'ULONG', 'ULONG', 'ULONG', 'WCHAR']
    lookUps = {}

    # Struct Members
    TitleIndex: ULONG
    Type: ULONG
    DataOffset: ULONG
    DataLength: ULONG
    NameLength: ULONG
    Name: WCHAR * 1

    def writeToMemory(self, uc: Uc, address: int):
        uc.mem_write(address, bytes(self))

# Struct KEY_VALUE_BASIC_INFORMATION
# Alias Names: _KEY_VALUE_BASIC_INFORMATION
# Alias Pointer Names: PKEY_VALUE_BASIC_INFORMATION

def get_KEY_VALUE_BASIC_INFORMATION(uc: Uc, address: int, em: EMU):
    return KEY_VALUE_BASIC_INFORMATION.from_buffer_copy(uc.mem_read(address, sizeof(KEY_VALUE_BASIC_INFORMATION)))

# Struct Aliases:
# get__KEY_VALUE_BASIC_INFORMATION = get_KEY_VALUE_BASIC_INFORMATION

# Struct Pointers:
PKEY_VALUE_BASIC_INFORMATION_32BIT = POINTER_32BIT
PKEY_VALUE_BASIC_INFORMATION_64BIT = POINTER_64BIT

class KEY_VALUE_BASIC_INFORMATION(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
    types = ['ULONG', 'ULONG', 'ULONG', 'WCHAR']
    lookUps = {}

    # Struct Members
    TitleIndex: ULONG
    Type: ULONG
    NameLength: ULONG
    Name: WCHAR * 1

    def writeToMemory(self, uc: Uc, address: int):
        uc.mem_write(address, bytes(self))

# Struct KEY_WRITE_TIME_INFORMATION
# Alias Names: _KEY_WRITE_TIME_INFORMATION
# Alias Pointer Names: PKEY_WRITE_TIME_INFORMATION

def get_KEY_WRITE_TIME_INFORMATION(uc: Uc, address: int, em: EMU):
    return KEY_WRITE_TIME_INFORMATION.from_buffer_copy(uc.mem_read(address, sizeof(KEY_WRITE_TIME_INFORMATION)))

# Struct Aliases:
# get__KEY_WRITE_TIME_INFORMATION = get_KEY_WRITE_TIME_INFORMATION

# Struct Pointers:
PKEY_WRITE_TIME_INFORMATION_32BIT = POINTER_32BIT
PKEY_WRITE_TIME_INFORMATION_64BIT = POINTER_64BIT

class KEY_WRITE_TIME_INFORMATION(LittleEndianStructure, metaclass=StructFieldsFromTypeHints):
    types = ['LARGE_INTEGER']
    lookUps = {}

    # Struct Members
    LastWriteTime: LARGE_INTEGER

    def writeToMemory(self, uc: Uc, address: int):
        uc.mem_write(address, bytes(self))

class WindowClass32(ctypes.LittleEndianStructure):
    _fields_ = [('style', ctypes.c_uint32), ('lpfnWndProc', ctypes.c_uint32), ('cbClsExtra', ctypes.c_int32), ('cbWndExtra', ctypes.c_int32), ('hInstance', ctypes.c_uint32), ('hIcon', ctypes.c_uint32), ('hCursor', ctypes.c_uint32), ('hbrBackground', ctypes.c_uint32), ('lpszMenuName', ctypes.c_uint32), ('lpszClassName', ctypes.c_uint32)]
    types = ['UINT', 'WNDPROC', 'int', 'int', 'HINSTANCE', 'HICON', 'HCURSOR', 'HBRUSH', 'LPCSTR', 'LPCSTR']
    lookUps = {}


class WindowClassEx32(ctypes.LittleEndianStructure):
    _fields_ = [('cbSize', ctypes.c_uint32), ('style', ctypes.c_uint32), ('lpfnWndProc', ctypes.c_uint32), ('cbClsExtra', ctypes.c_int32), ('cbWndExtra', ctypes.c_int32), ('hInstance', ctypes.c_uint32), ('hIcon', ctypes.c_uint32), ('hCursor', ctypes.c_uint32), ('hbrBackground', ctypes.c_uint32), ('lpszMenuName', ctypes.c_uint32), ('lpszClassName', ctypes.c_uint32), ('hIconSm', ctypes.c_uint32)]
    types = ['UINT', 'UINT', 'WNDPROC', 'int', 'int', 'HINSTANCE', 'HICON', 'HCURSOR', 'HBRUSH', 'LPCSTR', 'LPCSTR', 'HICON']
    lookUps = {}


class WindowCreate32(ctypes.LittleEndianStructure):
    _fields_ = [('lpCreateParams', ctypes.c_uint32), ('hInstance', ctypes.c_uint32), ('hMenu', ctypes.c_uint32), ('hwndParent', ctypes.c_uint32), ('cy', ctypes.c_int32), ('cx', ctypes.c_int32), ('y', ctypes.c_int32), ('x', ctypes.c_int32), ('style', ctypes.c_int32), ('lpszName', ctypes.c_uint32), ('lpszClass', ctypes.c_uint32), ('dwExStyle', ctypes.c_uint32)]
    types = ['LPVOID', 'HINSTANCE', 'HMENU', 'HWND', 'int', 'int', 'int', 'int', 'LONG', 'LPCSTR', 'LPCSTR', 'DWORD']
    lookUps = {}


class WindowCwp32(ctypes.LittleEndianStructure):
    _fields_ = [('lParam', ctypes.c_uint32), ('wParam', ctypes.c_uint32), ('message', ctypes.c_uint32), ('hwnd', ctypes.c_uint32)]
    types = ['LPARAM', 'WPARAM', 'UINT', 'HWND']
    lookUps = {}


class WindowCwpRet32(ctypes.LittleEndianStructure):
    _fields_ = [('lResult', ctypes.c_uint32), ('lParam', ctypes.c_uint32), ('wParam', ctypes.c_uint32), ('message', ctypes.c_uint32), ('hwnd', ctypes.c_uint32)]
    types = ['LRESULT', 'LPARAM', 'WPARAM', 'UINT', 'HWND']
    lookUps = {}


class WindowItem32(ctypes.LittleEndianStructure):
    _fields_ = [('mask', ctypes.c_uint32), ('iItem', ctypes.c_int32), ('iSubItem', ctypes.c_int32), ('state', ctypes.c_uint32), ('stateMask', ctypes.c_uint32), ('pszText', ctypes.c_uint32), ('cchTextMax', ctypes.c_int32), ('iImage', ctypes.c_int32), ('lParam', ctypes.c_uint32), ('iIndent', ctypes.c_int32), ('iGroupId', ctypes.c_int32), ('cColumns', ctypes.c_uint32), ('puColumns', ctypes.c_uint32), ('piColFmt', ctypes.c_uint32), ('iGroup', ctypes.c_int32)]
    types = ['UINT', 'int', 'int', 'UINT', 'UINT', 'LPSTR', 'int', 'int', 'LPARAM', 'int', 'int', 'UINT', 'PUINT', 'int *', 'int']
    lookUps = {}


class WindowGroup32(ctypes.LittleEndianStructure):
    _fields_ = [('cbSize', ctypes.c_uint32), ('mask', ctypes.c_uint32), ('pszHeader', ctypes.c_uint32), ('cchHeader', ctypes.c_int32), ('pszFooter', ctypes.c_uint32), ('cchFooter', ctypes.c_int32), ('iGroupId', ctypes.c_int32), ('stateMask', ctypes.c_uint32), ('state', ctypes.c_uint32), ('uAlign', ctypes.c_uint32), ('pszSubtitle', ctypes.c_uint32), ('cchSubtitle', ctypes.c_uint32), ('pszTask', ctypes.c_uint32), ('cchTask', ctypes.c_uint32), ('pszDescriptionTop', ctypes.c_uint32), ('cchDescriptionTop', ctypes.c_uint32), ('pszDescriptionBottom', ctypes.c_uint32), ('cchDescriptionBottom', ctypes.c_uint32), ('iTitleImage', ctypes.c_int32), ('iExtendedImage', ctypes.c_int32), ('iFirstItem', ctypes.c_int32), ('cItems', ctypes.c_uint32), ('pszSubsetTitle', ctypes.c_uint32), ('cchSubsetTitle', ctypes.c_uint32)]
    types = ['UINT', 'UINT', 'LPWSTR', 'int', 'LPWSTR', 'int', 'int', 'UINT', 'UINT', 'UINT', 'LPWSTR', 'UINT', 'LPWSTR', 'UINT', 'LPWSTR', 'UINT', 'LPWSTR', 'UINT', 'int', 'int', 'int', 'UINT', 'LPWSTR', 'UINT']
    lookUps = {}


class WindowInsertGroup32(ctypes.LittleEndianStructure):
    _fields_ = [('pfnGroupCompare', ctypes.c_uint32), ('pvData', ctypes.c_uint32), ('lvGroup', WindowGroup32)]
    types = ['PFNLVGROUPCOMPARE', 'void *', 'LVGROUP']
    lookUps = {}


class WindowCbtCreate32(ctypes.LittleEndianStructure):
    _fields_ = [('lpcs', ctypes.c_uint32), ('hwndInsertAfter', ctypes.c_uint32)]
    types = ['CREATESTRUCT *', 'HWND']
    lookUps = {}


class WindowClass64(ctypes.LittleEndianStructure):
    _fields_ = [('style', ctypes.c_uint32), ('lpfnWndProc', ctypes.c_uint64), ('cbClsExtra', ctypes.c_int32), ('cbWndExtra', ctypes.c_int32), ('hInstance', ctypes.c_uint64), ('hIcon', ctypes.c_uint64), ('hCursor', ctypes.c_uint64), ('hbrBackground', ctypes.c_uint64), ('lpszMenuName', ctypes.c_uint64), ('lpszClassName', ctypes.c_uint64)]
    types = ['UINT', 'WNDPROC', 'int', 'int', 'HINSTANCE', 'HICON', 'HCURSOR', 'HBRUSH', 'LPCSTR', 'LPCSTR']
    lookUps = {}


class WindowClassEx64(ctypes.LittleEndianStructure):
    _fields_ = [('cbSize', ctypes.c_uint32), ('style', ctypes.c_uint32), ('lpfnWndProc', ctypes.c_uint64), ('cbClsExtra', ctypes.c_int32), ('cbWndExtra', ctypes.c_int32), ('hInstance', ctypes.c_uint64), ('hIcon', ctypes.c_uint64), ('hCursor', ctypes.c_uint64), ('hbrBackground', ctypes.c_uint64), ('lpszMenuName', ctypes.c_uint64), ('lpszClassName', ctypes.c_uint64), ('hIconSm', ctypes.c_uint64)]
    types = ['UINT', 'UINT', 'WNDPROC', 'int', 'int', 'HINSTANCE', 'HICON', 'HCURSOR', 'HBRUSH', 'LPCSTR', 'LPCSTR', 'HICON']
    lookUps = {}


class WindowCreate64(ctypes.LittleEndianStructure):
    _fields_ = [('lpCreateParams', ctypes.c_uint64), ('hInstance', ctypes.c_uint64), ('hMenu', ctypes.c_uint64), ('hwndParent', ctypes.c_uint64), ('cy', ctypes.c_int32), ('cx', ctypes.c_int32), ('y', ctypes.c_int32), ('x', ctypes.c_int32), ('style', ctypes.c_int32), ('lpszName', ctypes.c_uint64), ('lpszClass', ctypes.c_uint64), ('dwExStyle', ctypes.c_uint32)]
    types = ['LPVOID', 'HINSTANCE', 'HMENU', 'HWND', 'int', 'int', 'int', 'int', 'LONG', 'LPCSTR', 'LPCSTR', 'DWORD']
    lookUps = {}


class WindowCwp64(ctypes.LittleEndianStructure):
    _fields_ = [('lParam', ctypes.c_uint64), ('wParam', ctypes.c_uint64), ('message', ctypes.c_uint32), ('hwnd', ctypes.c_uint64)]
    types = ['LPARAM', 'WPARAM', 'UINT', 'HWND']
    lookUps = {}


class WindowCwpRet64(ctypes.LittleEndianStructure):
    _fields_ = [('lResult', ctypes.c_uint64), ('lParam', ctypes.c_uint64), ('wParam', ctypes.c_uint64), ('message', ctypes.c_uint32), ('hwnd', ctypes.c_uint64)]
    types = ['LRESULT', 'LPARAM', 'WPARAM', 'UINT', 'HWND']
    lookUps = {}


class WindowItem64(ctypes.LittleEndianStructure):
    _fields_ = [('mask', ctypes.c_uint32), ('iItem', ctypes.c_int32), ('iSubItem', ctypes.c_int32), ('state', ctypes.c_uint32), ('stateMask', ctypes.c_uint32), ('pszText', ctypes.c_uint64), ('cchTextMax', ctypes.c_int32), ('iImage', ctypes.c_int32), ('lParam', ctypes.c_uint64), ('iIndent', ctypes.c_int32), ('iGroupId', ctypes.c_int32), ('cColumns', ctypes.c_uint32), ('puColumns', ctypes.c_uint64), ('piColFmt', ctypes.c_uint64), ('iGroup', ctypes.c_int32)]
    types = ['UINT', 'int', 'int', 'UINT', 'UINT', 'LPSTR', 'int', 'int', 'LPARAM', 'int', 'int', 'UINT', 'PUINT', 'int *', 'int']
    lookUps = {}


class WindowGroup64(ctypes.LittleEndianStructure):
    _fields_ = [('cbSize', ctypes.c_uint32), ('mask', ctypes.c_uint32), ('pszHeader', ctypes.c_uint64), ('cchHeader', ctypes.c_int32), ('pszFooter', ctypes.c_uint64), ('cchFooter', ctypes.c_int32), ('iGroupId', ctypes.c_int32), ('stateMask', ctypes.c_uint32), ('state', ctypes.c_uint32), ('uAlign', ctypes.c_uint32), ('pszSubtitle', ctypes.c_uint64), ('cchSubtitle', ctypes.c_uint32), ('pszTask', ctypes.c_uint64), ('cchTask', ctypes.c_uint32), ('pszDescriptionTop', ctypes.c_uint64), ('cchDescriptionTop', ctypes.c_uint32), ('pszDescriptionBottom', ctypes.c_uint64), ('cchDescriptionBottom', ctypes.c_uint32), ('iTitleImage', ctypes.c_int32), ('iExtendedImage', ctypes.c_int32), ('iFirstItem', ctypes.c_int32), ('cItems', ctypes.c_uint32), ('pszSubsetTitle', ctypes.c_uint64), ('cchSubsetTitle', ctypes.c_uint32)]
    types = ['UINT', 'UINT', 'LPWSTR', 'int', 'LPWSTR', 'int', 'int', 'UINT', 'UINT', 'UINT', 'LPWSTR', 'UINT', 'LPWSTR', 'UINT', 'LPWSTR', 'UINT', 'LPWSTR', 'UINT', 'int', 'int', 'int', 'UINT', 'LPWSTR', 'UINT']
    lookUps = {}


class WindowInsertGroup64(ctypes.LittleEndianStructure):
    _fields_ = [('pfnGroupCompare', ctypes.c_uint64), ('pvData', ctypes.c_uint64), ('lvGroup', WindowGroup64)]
    types = ['PFNLVGROUPCOMPARE', 'void *', 'LVGROUP']
    lookUps = {}


class WindowCbtCreate64(ctypes.LittleEndianStructure):
    _fields_ = [('lpcs', ctypes.c_uint64), ('hwndInsertAfter', ctypes.c_uint64)]
    types = ['CREATESTRUCT *', 'HWND']
    lookUps = {}
    
class ActivationContext32(C.LittleEndianStructure):
    _fields_ = [('cbSize', C.c_uint32), ('dwFlags', C.c_uint32), ('lpSource', C.c_uint32), ('wProcessorArchitecture', C.c_uint16), ('wLangId', C.c_uint16), ('lpAssemblyDirectory', C.c_uint32), ('lpResourceName', C.c_uint32), ('lpApplicationName', C.c_uint32), ('hModule', C.c_uint32)]
    names = [field[0] for field in _fields_]
    types = ['ULONG', 'DWORD', 'LPVOID', 'USHORT', 'LANGID', 'LPVOID', 'LPVOID', 'LPVOID', 'HMODULE']
    lookUps = {}


class ActivationContext64(C.LittleEndianStructure):
    _fields_ = [('cbSize', C.c_uint32), ('dwFlags', C.c_uint32), ('lpSource', C.c_uint64), ('wProcessorArchitecture', C.c_uint16), ('wLangId', C.c_uint16), ('lpAssemblyDirectory', C.c_uint64), ('lpResourceName', C.c_uint64), ('lpApplicationName', C.c_uint64), ('hModule', C.c_uint64)]
    names = [field[0] for field in _fields_]
    types = ActivationContext32.types
    lookUps = {}


class DllVersionInfo(C.LittleEndianStructure):
    _fields_ = [('cbSize', C.c_uint32), ('dwMajorVersion', C.c_uint32), ('dwMinorVersion', C.c_uint32), ('dwBuildNumber', C.c_uint32), ('dwPlatformID', C.c_uint32)]
    names = [field[0] for field in _fields_]
    types = ['DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD']
    lookUps = {4: {1: 'DLLVER_PLATFORM_WINDOWS', 2: 'DLLVER_PLATFORM_NT'}}


class DllVersionInfo2(C.LittleEndianStructure):
    _fields_ = DllVersionInfo._fields_ + [('dwFlags', C.c_uint32), ('ullVersion', C.c_uint64)]
    names = [field[0] for field in _fields_]
    types = DllVersionInfo.types + ['DWORD', 'ULONGLONG']
    lookUps = DllVersionInfo.lookUps


class WindowCommonControls(ctypes.LittleEndianStructure):
    _fields_ = [('dwSize', ctypes.c_uint32), ('dwICC', ctypes.c_uint32)]
    types = ['DWORD', 'DWORD']
    lookUps = {}


class WindowKeyboard32(ctypes.LittleEndianStructure):
    _fields_ = [('wVk', ctypes.c_uint16), ('wScan', ctypes.c_uint16), ('dwFlags', ctypes.c_uint32), ('time', ctypes.c_uint32), ('dwExtraInfo', ctypes.c_uint32)]
    types = ['WORD', 'WORD', 'DWORD', 'DWORD', 'ULONG_PTR']
    lookUps = {}


class WindowMouse32(ctypes.LittleEndianStructure):
    _fields_ = [('dx', ctypes.c_int32), ('dy', ctypes.c_int32), ('mouseData', ctypes.c_uint32), ('dwFlags', ctypes.c_uint32), ('time', ctypes.c_uint32), ('dwExtraInfo', ctypes.c_uint32)]
    types = ['LONG', 'LONG', 'DWORD', 'DWORD', 'DWORD', 'ULONG_PTR']
    lookUps = {}


class WindowKeyboard64(ctypes.LittleEndianStructure):
    _fields_ = [('wVk', ctypes.c_uint16), ('wScan', ctypes.c_uint16), ('dwFlags', ctypes.c_uint32), ('time', ctypes.c_uint32), ('dwExtraInfo', ctypes.c_uint64)]
    types = ['WORD', 'WORD', 'DWORD', 'DWORD', 'ULONG_PTR']
    lookUps = {}


class WindowMouse64(ctypes.LittleEndianStructure):
    _fields_ = [('dx', ctypes.c_int32), ('dy', ctypes.c_int32), ('mouseData', ctypes.c_uint32), ('dwFlags', ctypes.c_uint32), ('time', ctypes.c_uint32), ('dwExtraInfo', ctypes.c_uint64)]
    types = ['LONG', 'LONG', 'DWORD', 'DWORD', 'DWORD', 'ULONG_PTR']
    lookUps = {}


class WindowPosition32(ctypes.LittleEndianStructure):
    _fields_ = [('hwnd', ctypes.c_uint32), ('hwndInsertAfter', ctypes.c_uint32), ('x', ctypes.c_int32), ('y', ctypes.c_int32), ('cx', ctypes.c_int32), ('cy', ctypes.c_int32), ('flags', ctypes.c_uint32)]
    types = ['HWND', 'HWND', 'int', 'int', 'int', 'int', 'UINT']
    lookUps = {}


class WindowNotify32(ctypes.LittleEndianStructure):
    _fields_ = [('hwndFrom', ctypes.c_uint32), ('idFrom', ctypes.c_uint32), ('code', ctypes.c_uint32)]
    types = ['HWND', 'UINT_PTR', 'UINT']
    lookUps = {}


class WindowCopyData32(ctypes.LittleEndianStructure):
    _fields_ = [('dwData', ctypes.c_uint32), ('cbData', ctypes.c_uint32), ('lpData', ctypes.c_uint32)]
    types = ['ULONG_PTR', 'DWORD', 'LPVOID']
    lookUps = {}


class WindowPosition64(ctypes.LittleEndianStructure):
    _fields_ = [('hwnd', ctypes.c_uint64), ('hwndInsertAfter', ctypes.c_uint64), ('x', ctypes.c_int32), ('y', ctypes.c_int32), ('cx', ctypes.c_int32), ('cy', ctypes.c_int32), ('flags', ctypes.c_uint32)]
    types = ['HWND', 'HWND', 'int', 'int', 'int', 'int', 'UINT']
    lookUps = {}


class WindowNotify64(ctypes.LittleEndianStructure):
    _fields_ = [('hwndFrom', ctypes.c_uint64), ('idFrom', ctypes.c_uint64), ('code', ctypes.c_uint32)]
    types = ['HWND', 'UINT_PTR', 'UINT']
    lookUps = {}


class WindowCopyData64(ctypes.LittleEndianStructure):
    _fields_ = [('dwData', ctypes.c_uint64), ('cbData', ctypes.c_uint32), ('lpData', ctypes.c_uint64)]
    types = ['ULONG_PTR', 'DWORD', 'LPVOID']
    lookUps = {}
        
class COMMPROP(C.LittleEndianStructure):
    _fields_ = [('wPacketLength', C.c_uint16), ('wPacketVersion', C.c_uint16), ('dwServiceMask', C.c_uint32), ('dwReserved1', C.c_uint32), ('dwMaxTxQueue', C.c_uint32), ('dwMaxRxQueue', C.c_uint32), ('dwMaxBaud', C.c_uint32), ('dwProvSubType', C.c_uint32), ('dwProvCapabilities', C.c_uint32), ('dwSettableParams', C.c_uint32), ('dwSettableBaud', C.c_uint32), ('wSettableData', C.c_uint16), ('wSettableStopParity', C.c_uint16), ('dwCurrentTxQueue', C.c_uint32), ('dwCurrentRxQueue', C.c_uint32), ('dwProvSpec1', C.c_uint32), ('dwProvSpec2', C.c_uint32), ('wcProvChar', C.c_uint16)]
    types = ['WORD', 'WORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'WORD', 'WORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'WCHAR']
    lookUps = {2: {1: 'SP_SERIALCOMM'}, 6: {0x10000000: 'BAUD_USER'}, 7: {1: 'PST_RS232'}, 8: {0xC0: 'PCF_TOTALTIMEOUTS | PCF_INTTIMEOUTS'}}


class TIME_FIELDS(C.LittleEndianStructure):
    _fields_ = [('Year', C.c_int16), ('Month', C.c_int16), ('Day', C.c_int16), ('Hour', C.c_int16), ('Minute', C.c_int16), ('Second', C.c_int16), ('Milliseconds', C.c_int16), ('Weekday', C.c_int16)]
    types = ['CSHORT', 'CSHORT', 'CSHORT', 'CSHORT', 'CSHORT', 'CSHORT', 'CSHORT', 'CSHORT']
    lookUps = {7: {0: 'Sunday', 1: 'Monday', 2: 'Tuesday', 3: 'Wednesday', 4: 'Thursday', 5: 'Friday', 6: 'Saturday'}}


class HW_PROFILE_INFOA(C.LittleEndianStructure):
    _fields_ = [('dwDockInfo', C.c_uint32), ('szHwProfileGuid', C.c_char * 39), ('szHwProfileName', C.c_char * 80)]
    types = ['DWORD', 'CHAR[39]', 'CHAR[80]']
    lookUps = {0: {1: 'DOCKINFO_UNDOCKED', 2: 'DOCKINFO_DOCKED', 4: 'DOCKINFO_USER_SUPPLIED'}}


class HW_PROFILE_INFOW(C.LittleEndianStructure):
    _fields_ = [('dwDockInfo', C.c_uint32), ('szHwProfileGuid', C.c_uint16 * 39), ('szHwProfileName', C.c_uint16 * 80)]
    types = ['DWORD', 'WCHAR[39]', 'WCHAR[80]']
    lookUps = {0: {1: 'DOCKINFO_UNDOCKED', 2: 'DOCKINFO_DOCKED', 4: 'DOCKINFO_USER_SUPPLIED'}}


class MEMORYSTATUS32(C.LittleEndianStructure):
    _fields_ = [('dwLength', C.c_uint32), ('dwMemoryLoad', C.c_uint32), ('dwTotalPhys', C.c_uint32), ('dwAvailPhys', C.c_uint32), ('dwTotalPageFile', C.c_uint32), ('dwAvailPageFile', C.c_uint32), ('dwTotalVirtual', C.c_uint32), ('dwAvailVirtual', C.c_uint32)]
    types = ['DWORD', 'DWORD', 'SIZE_T', 'SIZE_T', 'SIZE_T', 'SIZE_T', 'SIZE_T', 'SIZE_T']
    lookUps = {}


class MEMORYSTATUS64(C.LittleEndianStructure):
    _fields_ = [('dwLength', C.c_uint32), ('dwMemoryLoad', C.c_uint32), ('dwTotalPhys', C.c_uint64), ('dwAvailPhys', C.c_uint64), ('dwTotalPageFile', C.c_uint64), ('dwAvailPageFile', C.c_uint64), ('dwTotalVirtual', C.c_uint64), ('dwAvailVirtual', C.c_uint64)]
    types = ['DWORD', 'DWORD', 'SIZE_T', 'SIZE_T', 'SIZE_T', 'SIZE_T', 'SIZE_T', 'SIZE_T']
    lookUps = {}


class JOB_ACCOUNTING_INFORMATION(C.LittleEndianStructure):
    _fields_ = [('TotalUserTime', C.c_int64), ('TotalKernelTime', C.c_int64), ('ThisPeriodTotalUserTime', C.c_int64), ('ThisPeriodTotalKernelTime', C.c_int64), ('TotalPageFaultCount', C.c_uint32), ('TotalProcesses', C.c_uint32), ('ActiveProcesses', C.c_uint32), ('TotalTerminatedProcesses', C.c_uint32)]
    types = ['LARGE_INTEGER', 'LARGE_INTEGER', 'LARGE_INTEGER', 'LARGE_INTEGER', 'DWORD', 'DWORD', 'DWORD', 'DWORD']
    lookUps = {}


class JOB_IO_COUNTERS(C.LittleEndianStructure):
    _fields_ = [('ReadOperationCount', C.c_uint64), ('WriteOperationCount', C.c_uint64), ('OtherOperationCount', C.c_uint64), ('ReadTransferCount', C.c_uint64), ('WriteTransferCount', C.c_uint64), ('OtherTransferCount', C.c_uint64)]
    types = ['ULONGLONG', 'ULONGLONG', 'ULONGLONG', 'ULONGLONG', 'ULONGLONG', 'ULONGLONG']
    lookUps = {}


class JOB_IO_ACCOUNTING_INFORMATION(C.LittleEndianStructure):
    _fields_ = [('BasicInfo', JOB_ACCOUNTING_INFORMATION), ('IoInfo', JOB_IO_COUNTERS)]
    types = ['struct', 'struct']
    lookUps = {}


class JOB_PROCESS_ID_HEADER(C.LittleEndianStructure):
    _fields_ = [('NumberOfAssignedProcesses', C.c_uint32), ('NumberOfProcessIdsInList', C.c_uint32)]
    types = ['DWORD', 'DWORD']
    lookUps = {}


class WTS_SESSION_INFO32(C.LittleEndianStructure):
    _fields_ = [('SessionId', C.c_uint32), ('pWinStationName', C.c_uint32), ('State', C.c_uint32)]
    types = ['DWORD', 'LPSTR', 'DWORD']
    lookUps = {2: ReverseLookUps.terminalStates}


class WTS_SESSION_INFO64(C.LittleEndianStructure):
    _fields_ = [('SessionId', C.c_uint32), ('pWinStationName', C.c_uint64), ('State', C.c_uint32)]
    types = ['DWORD', 'LPSTR', 'DWORD']
    lookUps = {2: ReverseLookUps.terminalStates}


class RTL_QUERY_REGISTRY_TABLE32(C.LittleEndianStructure):
    _fields_ = [('QueryRoutine', C.c_uint32), ('Flags', C.c_uint32), ('Name', C.c_uint32), ('EntryContext', C.c_uint32), ('DefaultType', C.c_uint32), ('DefaultData', C.c_uint32), ('DefaultLength', C.c_uint32)]
    types = ['PRTL_QUERY_REGISTRY_ROUTINE', 'RTL_QUERY_REGISTRY_FLAGS', 'PWSTR', 'PVOID', 'ULONG', 'PVOID', 'ULONG']
    lookUps = {}

class RTL_QUERY_REGISTRY_TABLE64(C.LittleEndianStructure):
    _fields_ = [('QueryRoutine', C.c_uint64), ('Flags', C.c_uint32), ('Name', C.c_uint64), ('EntryContext', C.c_uint64), ('DefaultType', C.c_uint32), ('DefaultData', C.c_uint64), ('DefaultLength', C.c_uint32)]
    types = ['PRTL_QUERY_REGISTRY_ROUTINE', 'RTL_QUERY_REGISTRY_FLAGS', 'PWSTR', 'PVOID', 'ULONG', 'PVOID', 'ULONG']
    lookUps = {}

class USER_INFO_1_32(C.LittleEndianStructure):
    _fields_ = [('usri1_name', C.c_uint32), ('usri1_password', C.c_uint32), ('usri1_password_age', C.c_uint32), ('usri1_priv', C.c_uint32), ('usri1_home_dir', C.c_uint32), ('usri1_comment', C.c_uint32), ('usri1_flags', C.c_uint32), ('usri1_script_path', C.c_uint32)]
    types = ['PWSTR', 'PVOID', 'DWORD', 'DWORD', 'PWSTR', 'PWSTR', 'DWORD', 'PWSTR']
    lookUps = {}

class USER_INFO_1_64(C.LittleEndianStructure):
    _fields_ = [('usri1_name', C.c_uint64), ('usri1_password', C.c_uint64), ('usri1_password_age', C.c_uint32), ('usri1_priv', C.c_uint32), ('usri1_home_dir', C.c_uint64), ('usri1_comment', C.c_uint64), ('usri1_flags', C.c_uint32), ('usri1_script_path', C.c_uint64)]
    types = ['PWSTR', 'PVOID', 'DWORD', 'DWORD', 'PWSTR', 'PWSTR', 'DWORD', 'PWSTR']
    lookUps = {}


class IP_ADDR_STRING32(C.LittleEndianStructure):
    _fields_ = [('Next', C.c_uint32), ('IpAddress', C.c_char * 16), ('IpMask', C.c_char * 16), ('Context', C.c_uint32)]

    types = ['PVOID', 'CHAR[16]', 'CHAR[16]', 'DWORD']
    lookUps = {}

class IP_ADAPTER_INFO32(C.LittleEndianStructure):
    _fields_ = [('Next', C.c_uint32), ('ComboIndex', C.c_uint32), ('AdapterName', C.c_char * 260), ('Description', C.c_char * 132), ('AddressLength', C.c_uint32), ('Address', C.c_ubyte * 8), ('Index', C.c_uint32), ('Type', C.c_uint32), ('DhcpEnabled', C.c_uint32), ('CurrentIpAddress', C.c_uint32), ('IpAddressList', IP_ADDR_STRING32), ('GatewayList', IP_ADDR_STRING32), ('DhcpServer', IP_ADDR_STRING32), ('HaveWins', C.c_int32), ('PrimaryWinsServer', IP_ADDR_STRING32), ('SecondaryWinsServer', IP_ADDR_STRING32), ('LeaseObtained', C.c_int32), ('LeaseExpires', C.c_int32)]

    types = ['PVOID', 'DWORD', 'CHAR[260]', 'CHAR[132]', 'DWORD', 'BYTE[8]', 'DWORD', 'DWORD', 'DWORD', 'PVOID', 'IP_ADDR_STRING', 'IP_ADDR_STRING', 'IP_ADDR_STRING', 'BOOL', 'IP_ADDR_STRING', 'IP_ADDR_STRING', '__time32_t', '__time32_t']
    lookUps = {7: {6: 'IF_TYPE_ETHERNET_CSMACD', 24: 'IF_TYPE_SOFTWARE_LOOPBACK', 71: 'IF_TYPE_IEEE80211', 131: 'IF_TYPE_TUNNEL'}}

class WKSTA_INFO_100_32(C.LittleEndianStructure):
    _fields_ = [('wki100_platform_id', C.c_uint32), ('wki100_computername', C.c_uint32), ('wki100_langroup', C.c_uint32), ('wki100_ver_major', C.c_uint32), ('wki100_ver_minor', C.c_uint32)]

    types = ['DWORD', 'PWSTR', 'PWSTR', 'DWORD', 'DWORD']
    lookUps = {0: {500: 'PLATFORM_ID_NT'}}

class WKSTA_INFO_101_32(C.LittleEndianStructure):
    _fields_ = [('wki101_platform_id', C.c_uint32), ('wki101_computername', C.c_uint32), ('wki101_langroup', C.c_uint32), ('wki101_ver_major', C.c_uint32), ('wki101_ver_minor', C.c_uint32), ('wki101_lanroot', C.c_uint32)]

    types = ['DWORD', 'PWSTR', 'PWSTR', 'DWORD', 'DWORD', 'PWSTR']
    lookUps = {0: {500: 'PLATFORM_ID_NT'}}

class WKSTA_INFO_102_32(C.LittleEndianStructure):
    _fields_ = [('wki102_platform_id', C.c_uint32), ('wki102_computername', C.c_uint32), ('wki102_langroup', C.c_uint32), ('wki102_ver_major', C.c_uint32), ('wki102_ver_minor', C.c_uint32), ('wki102_lanroot', C.c_uint32), ('wki102_logged_on_users', C.c_uint32)]

    types = ['DWORD', 'PWSTR', 'PWSTR', 'DWORD', 'DWORD', 'PWSTR', 'DWORD']
    lookUps = {0: {500: 'PLATFORM_ID_NT'}}

class IP_ADDR_STRING64(C.LittleEndianStructure):
    _fields_ = [('Next', C.c_uint64), ('IpAddress', C.c_char * 16), ('IpMask', C.c_char * 16), ('Context', C.c_uint32)]

    types = ['PVOID', 'CHAR[16]', 'CHAR[16]', 'DWORD']
    lookUps = {}

class IP_ADAPTER_INFO64(C.LittleEndianStructure):
    _fields_ = [('Next', C.c_uint64), ('ComboIndex', C.c_uint32), ('AdapterName', C.c_char * 260), ('Description', C.c_char * 132), ('AddressLength', C.c_uint32), ('Address', C.c_ubyte * 8), ('Index', C.c_uint32), ('Type', C.c_uint32), ('DhcpEnabled', C.c_uint32), ('CurrentIpAddress', C.c_uint64), ('IpAddressList', IP_ADDR_STRING64), ('GatewayList', IP_ADDR_STRING64), ('DhcpServer', IP_ADDR_STRING64), ('HaveWins', C.c_int32), ('PrimaryWinsServer', IP_ADDR_STRING64), ('SecondaryWinsServer', IP_ADDR_STRING64), ('LeaseObtained', C.c_int64), ('LeaseExpires', C.c_int64)]

    types = ['PVOID', 'DWORD', 'CHAR[260]', 'CHAR[132]', 'DWORD', 'BYTE[8]', 'DWORD', 'DWORD', 'DWORD', 'PVOID', 'IP_ADDR_STRING', 'IP_ADDR_STRING', 'IP_ADDR_STRING', 'BOOL', 'IP_ADDR_STRING', 'IP_ADDR_STRING', '__time64_t', '__time64_t']
    lookUps = {7: {6: 'IF_TYPE_ETHERNET_CSMACD', 24: 'IF_TYPE_SOFTWARE_LOOPBACK', 71: 'IF_TYPE_IEEE80211', 131: 'IF_TYPE_TUNNEL'}}

class WKSTA_INFO_100_64(C.LittleEndianStructure):
    _fields_ = [('wki100_platform_id', C.c_uint32), ('wki100_computername', C.c_uint64), ('wki100_langroup', C.c_uint64), ('wki100_ver_major', C.c_uint32), ('wki100_ver_minor', C.c_uint32)]

    types = ['DWORD', 'PWSTR', 'PWSTR', 'DWORD', 'DWORD']
    lookUps = {0: {500: 'PLATFORM_ID_NT'}}

class WKSTA_INFO_101_64(C.LittleEndianStructure):
    _fields_ = [('wki101_platform_id', C.c_uint32), ('wki101_computername', C.c_uint64), ('wki101_langroup', C.c_uint64), ('wki101_ver_major', C.c_uint32), ('wki101_ver_minor', C.c_uint32), ('wki101_lanroot', C.c_uint64)]

    types = ['DWORD', 'PWSTR', 'PWSTR', 'DWORD', 'DWORD', 'PWSTR']
    lookUps = {0: {500: 'PLATFORM_ID_NT'}}

class WKSTA_INFO_102_64(C.LittleEndianStructure):
    _fields_ = [('wki102_platform_id', C.c_uint32), ('wki102_computername', C.c_uint64), ('wki102_langroup', C.c_uint64), ('wki102_ver_major', C.c_uint32), ('wki102_ver_minor', C.c_uint32), ('wki102_lanroot', C.c_uint64), ('wki102_logged_on_users', C.c_uint32)]

    types = ['DWORD', 'PWSTR', 'PWSTR', 'DWORD', 'DWORD', 'PWSTR', 'DWORD']
    lookUps = {0: {500: 'PLATFORM_ID_NT'}}

class STAT_WORKSTATION_0(C.LittleEndianStructure):
    _fields_ = [('StatisticsStartTime', C.c_int64), ('BytesReceived', C.c_int64), ('SmbsReceived', C.c_int64), ('PagingReadBytesRequested', C.c_int64), ('NonPagingReadBytesRequested', C.c_int64), ('CacheReadBytesRequested', C.c_int64), ('NetworkReadBytesRequested', C.c_int64), ('BytesTransmitted', C.c_int64), ('SmbsTransmitted', C.c_int64), ('PagingWriteBytesRequested', C.c_int64), ('NonPagingWriteBytesRequested', C.c_int64), ('CacheWriteBytesRequested', C.c_int64), ('NetworkWriteBytesRequested', C.c_int64), ('InitiallyFailedOperations', C.c_uint32), ('FailedCompletionOperations', C.c_uint32), ('ReadOperations', C.c_uint32), ('RandomReadOperations', C.c_uint32), ('ReadSmbs', C.c_uint32), ('LargeReadSmbs', C.c_uint32), ('SmallReadSmbs', C.c_uint32), ('WriteOperations', C.c_uint32), ('RandomWriteOperations', C.c_uint32), ('WriteSmbs', C.c_uint32), ('LargeWriteSmbs', C.c_uint32), ('SmallWriteSmbs', C.c_uint32), ('RawReadsDenied', C.c_uint32), ('RawWritesDenied', C.c_uint32), ('NetworkErrors', C.c_uint32), ('Sessions', C.c_uint32), ('FailedSessions', C.c_uint32), ('Reconnects', C.c_uint32), ('CoreConnects', C.c_uint32), ('Lanman20Connects', C.c_uint32), ('Lanman21Connects', C.c_uint32), ('LanmanNtConnects', C.c_uint32), ('ServerDisconnects', C.c_uint32), ('HungSessions', C.c_uint32), ('UseCount', C.c_uint32), ('FailedUseCount', C.c_uint32), ('CurrentCommands', C.c_uint32)]
    types = ['LARGE_INTEGER', 'LARGE_INTEGER', 'LARGE_INTEGER', 'LARGE_INTEGER', 'LARGE_INTEGER', 'LARGE_INTEGER', 'LARGE_INTEGER', 'LARGE_INTEGER', 'LARGE_INTEGER', 'LARGE_INTEGER', 'LARGE_INTEGER', 'LARGE_INTEGER', 'LARGE_INTEGER', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD']
    lookUps = {}

class STAT_SERVER_0(C.LittleEndianStructure):
    _fields_ = [('sts0_start', C.c_uint32), ('sts0_fopens', C.c_uint32), ('sts0_devopens', C.c_uint32), ('sts0_jobsqueued', C.c_uint32), ('sts0_sopens', C.c_uint32), ('sts0_stimedout', C.c_uint32), ('sts0_serrorout', C.c_uint32), ('sts0_pwerrors', C.c_uint32), ('sts0_permerrors', C.c_uint32), ('sts0_syserrors', C.c_uint32), ('sts0_bytessent_low', C.c_uint32), ('sts0_bytessent_high', C.c_uint32), ('sts0_bytesrcvd_low', C.c_uint32), ('sts0_bytesrcvd_high', C.c_uint32), ('sts0_avresponse', C.c_uint32), ('sts0_reqbufneed', C.c_uint32), ('sts0_bigbufneed', C.c_uint32)]
    types = ['DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'DWORD']
    lookUps = {}


class MD5_CTX(C.LittleEndianStructure):
    _fields_ = [('i', C.c_uint32 * 2), ('buf', C.c_uint32 * 4), ('input', C.c_ubyte * 64), ('digest', C.c_ubyte * 16)]
    types = ['ULONG[2]', 'ULONG[4]', 'BYTE[64]', 'BYTE[16]']
    lookUps = {}

class BCRYPT_RSAKEY_BLOB(C.LittleEndianStructure):
    _fields_ = [('Magic', C.c_uint32), ('BitLength', C.c_uint32), ('cbPublicExp', C.c_uint32), ('cbModulus', C.c_uint32), ('cbPrime1', C.c_uint32), ('cbPrime2', C.c_uint32)]
    types = ['BCRYPT_RSA_MAGIC', 'ULONG', 'ULONG', 'ULONG', 'ULONG', 'ULONG']
    lookUps = {0: {0x31415352: 'BCRYPT_RSAPUBLIC_MAGIC', 0x32415352: 'BCRYPT_RSAPRIVATE_MAGIC', 0x33415352: 'BCRYPT_RSAFULLPRIVATE_MAGIC'}}


class COORD(C.LittleEndianStructure):
    _fields_ = [('X', C.c_int16), ('Y', C.c_int16)]
    types = ['SHORT', 'SHORT']
    lookUps = {}

class SMALL_RECT(C.LittleEndianStructure):
    _fields_ = [('Left', C.c_int16), ('Top', C.c_int16), ('Right', C.c_int16), ('Bottom', C.c_int16)]
    types = ['SHORT', 'SHORT', 'SHORT', 'SHORT']
    lookUps = {}

class CONSOLE_SCREEN_BUFFER_INFO(C.LittleEndianStructure):
    _fields_ = [('dwSize', COORD), ('dwCursorPosition', COORD), ('wAttributes', C.c_uint16), ('srWindow', SMALL_RECT), ('dwMaximumWindowSize', COORD)]
    types = ['COORD', 'COORD', 'WORD', 'SMALL_RECT', 'COORD']
    lookUps = {2: {1: 'FOREGROUND_BLUE', 2: 'FOREGROUND_GREEN', 4: 'FOREGROUND_RED', 8: 'FOREGROUND_INTENSITY', 16: 'BACKGROUND_BLUE', 32: 'BACKGROUND_GREEN', 64: 'BACKGROUND_RED', 128: 'BACKGROUND_INTENSITY'}}

class CONSOLE_SCREEN_BUFFER_INFOEX(C.LittleEndianStructure):
    _fields_ = [('cbSize', C.c_uint32), ('dwSize', COORD), ('dwCursorPosition', COORD), ('wAttributes', C.c_uint16), ('srWindow', SMALL_RECT), ('dwMaximumWindowSize', COORD), ('wPopupAttributes', C.c_uint16), ('bFullscreenSupported', C.c_int32), ('ColorTable', C.c_uint32 * 16)]
    types = ['ULONG', 'COORD', 'COORD', 'WORD', 'SMALL_RECT', 'COORD', 'WORD', 'BOOL', 'COLORREF[16]']
    lookUps = {3: CONSOLE_SCREEN_BUFFER_INFO.lookUps[2], 6: CONSOLE_SCREEN_BUFFER_INFO.lookUps[2]}

class CONSOLE_HISTORY_INFO(C.LittleEndianStructure):
    _fields_ = [('cbSize', C.c_uint32), ('HistoryBufferSize', C.c_uint32), ('NumberOfHistoryBuffers', C.c_uint32), ('dwFlags', C.c_uint32)]
    types = ['UINT', 'UINT', 'UINT', 'DWORD']
    lookUps = {3: {1: 'HISTORY_NO_DUP_FLAG'}}

class ALTTABINFO(C.LittleEndianStructure):
    _fields_ = [('cbSize', C.c_uint32), ('cItems', C.c_int32), ('cColumns', C.c_int32), ('cRows', C.c_int32), ('iColFocus', C.c_int32), ('iRowFocus', C.c_int32), ('cxItem', C.c_int32), ('cyItem', C.c_int32), ('ptStart', POINT)]
    types = ['DWORD', 'int', 'int', 'int', 'int', 'int', 'int', 'int', 'POINT']
    lookUps = {}

class MENUINFO:
    class ARCH32(C.LittleEndianStructure):
        _fields_ = [('cbSize', C.c_uint32), ('fMask', C.c_uint32), ('dwStyle', C.c_uint32), ('cyMax', C.c_uint32), ('hbrBack', C.c_uint32), ('dwContextHelpID', C.c_uint32), ('dwMenuData', C.c_uint32)]
        types = ['DWORD', 'DWORD', 'DWORD', 'UINT', 'HBRUSH', 'DWORD', 'ULONG_PTR']
        lookUps = {1: {1: 'MIM_MAXHEIGHT', 2: 'MIM_BACKGROUND', 4: 'MIM_HELPID', 8: 'MIM_MENUDATA', 16: 'MIM_STYLE', 0x80000000: 'MIM_APPLYTOSUBMENUS'}, 2: {0x40000000: 'MNS_NOCHECK', 0x8000000: 'MNS_MODELESS', 0x10000000: 'MNS_DRAGDROP', 0x20000000: 'MNS_AUTODISMISS', 0x4000000: 'MNS_NOTIFYBYPOS', 0x2000000: 'MNS_CHECKORBMP'}}
    class ARCH64(C.LittleEndianStructure):
        _fields_ = [('cbSize', C.c_uint32), ('fMask', C.c_uint32), ('dwStyle', C.c_uint32), ('cyMax', C.c_uint32), ('hbrBack', C.c_uint64), ('dwContextHelpID', C.c_uint32), ('dwMenuData', C.c_uint64)]
        types = ['DWORD', 'DWORD', 'DWORD', 'UINT', 'HBRUSH', 'DWORD', 'ULONG_PTR']
        lookUps = {1: {1: 'MIM_MAXHEIGHT', 2: 'MIM_BACKGROUND', 4: 'MIM_HELPID', 8: 'MIM_MENUDATA', 16: 'MIM_STYLE', 0x80000000: 'MIM_APPLYTOSUBMENUS'}, 2: {0x40000000: 'MNS_NOCHECK', 0x8000000: 'MNS_MODELESS', 0x10000000: 'MNS_DRAGDROP', 0x20000000: 'MNS_AUTODISMISS', 0x4000000: 'MNS_NOTIFYBYPOS', 0x2000000: 'MNS_CHECKORBMP'}}

