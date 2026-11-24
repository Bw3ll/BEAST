from __future__ import annotations

import ctypes
import inspect

if inspect.isbuiltin(ctypes.sizeof):
    _original_sizeof = ctypes.sizeof

    def custom_sizeof(obj):
        if isinstance(obj, _VersionedMeta):
            return obj.sizeof()
        else:
            return _original_sizeof(obj)


from ctypes import LittleEndianStructure, c_byte, c_char, c_double, c_float, c_int16, c_int32, c_int64, c_ubyte, c_uint16, c_uint32, c_uint64, c_ushort, c_wchar, sizeof, Structure, _SimpleCData
from struct import unpack
from beast.beast.DLLs.emu_helpers.handles import Handle, HandlesDict
import traceback
from beast.beast.helper.ctypesUnion import LittleEndianUnion
from unicorn import Uc, UcError
from abc import ABCMeta
#from typing import TypeVar, Generic, TYPE_CHECKING, ClassVar
import typing
from typing_extensions import *
import dataclasses
from dataclasses import dataclass
import copy as _copy
from .versioning import *
import functools
import sys
#import ctypes

if TYPE_CHECKING:
    from .emu import EMU

_T32 = TypeVar("T32")
_T64 = TypeVar("T64")

ARCHED = TypeAliasType("ARCHED", Union[_T32, _T64], type_params=(_T32, _T64))

# Window C Type Mappings
# Inspired by WinTypes from cTypes
# https://github.com/python/cpython/blob/main/Lib/ctypes/wintypes.py

MAX_PATH = 260
NULL = 0

# General Types
BYTE = c_byte
UBYTE = c_ubyte
WORD = c_ushort
DWORD = c_uint32
QWORD = c_uint64

DWORD64 = c_uint64

CHAR = c_char
WCHAR = c_wchar
UCHAR = c_ubyte

BOOLEAN = BYTE
BOOL = c_uint32

USHORT = c_uint16
SHORT = c_int16

UINT = c_uint32
INT = c_int32

ULONG = c_uint32 # Windows LONG is 4 bytes
LONG = c_int32 # Unix LONG is 8 bytes

ULONGLONG = c_uint64
LONGLONG = c_int64

ULONG64 = ULONGLONG

DOUBLE = c_double
FLOAT = c_float

# 32 Bit Pointers / Const Pointers
LPCWSTR_32BIT = LPWSTR_32BIT = PWSTR_32BIT = c_uint32
LPCSTR_32BIT = LPSTR_32BIT = PSTR_32BIT = c_uint32
LPCVOID_32BIT = LPVOID_32BIT = PVOID_32BIT = c_uint32

# 64 Bit Pointers / Const Pointers
LPCWSTR_64BIT = LPWSTR_64BIT = PWSTR_64BIT = c_uint64
LPCSTR_64BIT = LPSTR_64BIT = PSTR_64BIT = c_uint64
LPCVOID_64BIT = LPVOID_64BIT = PVOID_64BIT = c_uint64

# Params 32 Bit 
WPARAM_32BIT = c_uint32
LPARAM_32BIT = c_int32

# Params 64 Bit
WPARAM_64BIT = c_uint64
LPARAM_64BIT = c_int64

ATOM = WORD
LANGID = WORD
SECURITY_DESCRIPTOR_CONTROL = WORD

COLORREF = DWORD
LGRPID = DWORD
LCTYPE = DWORD
LCID = DWORD

DWORD_PTR_32BIT = c_uint32
DWORD_PTR_64BIT = c_uint64
ULONG_PTR_32BIT = c_uint32
ULONG_PTR_64BIT = c_uint64

PULONGLONG_32BIT = c_uint32
PULONGLONG_64BIT = c_uint64

SIZE_T_32BIT = ULONG_PTR_32BIT
SIZE_T_64BIT = ULONG_PTR_64BIT

LMSTR = c_uint32
LPPROC_THREAD_ATTRIBUTE_LIST_32BIT = c_uint32
LPPROC_THREAD_ATTRIBUTE_LIST_64BIT = c_uint64

# Handles 32 Bit
HANDLE_32BIT = c_uint32 # Base Handle

HACCEL_32BIT = HBITMAP_32BIT = HBRUSH_32BIT = HCOLORSPACE_32BIT = HDC_32BIT = HDESK_32BIT = HDWP_32BIT = HENHMETAFILE_32BIT = HFONT_32BIT = HGDIOBJ_32BIT = HGLOBAL_32BIT = HHOOK_32BIT = HICON_32BIT = HINSTANCE_32BIT = HKEY_32BIT = HKL_32BIT = HLOCAL_32BIT = HMENU_32BIT = HMETAFILE_32BIT = HMODULE_32BIT = HMONITOR_32BIT = HPALETTE_32BIT = HPEN_32BIT = HRGN_32BIT = HRSRC_32BIT = HSTR_32BIT = HTASK_32BIT = HWINSTA_32BIT = HWND_32BIT = SC_HANDLE_32BIT = SERVICE_STATUS_HANDLE_32BIT = HANDLE_32BIT

# Handles 64 Bit
HANDLE_64BIT = c_uint64 # Base Handle

HACCEL_64BIT = HBITMAP_64BIT = HBRUSH_64BIT = HCOLORSPACE_64BIT = HDC_64BIT = HDESK_64BIT = HDWP_64BIT = HENHMETAFILE_64BIT = HFONT_64BIT = HGDIOBJ_64BIT = HGLOBAL_64BIT = HHOOK_64BIT = HICON_64BIT = HINSTANCE_64BIT = HKEY_64BIT = HKL_64BIT = HLOCAL_64BIT = HMENU_64BIT = HMETAFILE_64BIT = HMODULE_64BIT = HMONITOR_64BIT = HPALETTE_64BIT = HPEN_64BIT = HRGN_64BIT = HRSRC_64BIT = HSTR_64BIT = HTASK_64BIT = HWINSTA_64BIT = HWND_64BIT = SC_HANDLE_64BIT = SERVICE_STATUS_HANDLE_64BIT = HANDLE_64BIT

# Pointer to Types / Handles 32 Bit
LPBOOL_32BIT = PBOOL_32BIT = PBOOLEAN_32BIT = LPBYTE_32BIT = PBYTE_32BIT = PCHAR_32BIT = LPCOLORREF_32BIT = LPDWORD_32BIT = PDWORD_32BIT = LPFILETIME_32BIT = PFILETIME_32BIT = PFLOAT_32BIT = LPHANDLE_32BIT = PHANDLE_32BIT = PHKEY_32BIT = LPHKL_32BIT = LPINT_32BIT = PINT_32BIT = PLCID_32BIT = LPLONG_32BIT = PLONG_32BIT = LPSC_HANDLE_32BIT = PSHORT_32BIT = LPUINT_32BIT = PUINT_32BIT = PULONG_32BIT = PUSHORT_32BIT = PWCHAR_32BIT = LPWORD_32BIT = PWORD_32BIT = c_uint32

# Pointer to Types / Handles 64 Bit
LPBOOL_64BIT = PBOOL_64BIT = PBOOLEAN_64BIT = LPBYTE_64BIT = PBYTE_64BIT = PCHAR_64BIT = LPCOLORREF_64BIT = LPDWORD_64BIT = PDWORD_64BIT = LPFILETIME_64BIT = PFILETIME_64BIT = PFLOAT_64BIT = LPHANDLE_64BIT = PHANDLE_64BIT = PHKEY_64BIT = LPHKL_64BIT = LPINT_64BIT = PINT_64BIT = PLCID_64BIT = LPLONG_64BIT = PLONG_64BIT = LPSC_HANDLE_64BIT = PSHORT_64BIT = LPUINT_64BIT = PUINT_64BIT = PULONG_64BIT = PUSHORT_64BIT = PWCHAR_64BIT = LPWORD_64BIT = PWORD_64BIT = c_uint64

# Pointers to Structures 32 Bit
POINTER_32BIT = c_uint32 # Base Pointer

# Pointers to Structures 64 Bit
POINTER_64BIT = c_uint64 # Base Pointer

POINTER = ARCHED[c_uint32, c_int64]

def _annotations_from_namespace(cls, namespace: dict):
    if "__annotations__" in namespace:
        class AnnotationDummy:
            __annotations__ = namespace.get("__annotations__", {})

        if "__module__" not in namespace:
            raise RuntimeError("Error: namespace must contain __module__")
        
        return get_type_hints(AnnotationDummy, globalns=sys.modules[namespace["__module__"]].__dict__, localns=namespace)
    elif sys.version_info >= (3, 14):
        from annotationlib import get_annotate_from_class_namespace, call_annotate_function, Format
        if annotate_func := get_annotate_from_class_namespace(namespace):
            return call_annotate_function(annotate_func, Format.VALUE)
        return {}
    else:
        return {}

# Strcture Meta Class
# Based on https://blag.nullteilerfrei.de/2021/06/20/prettier-struct-definitions-for-python-ctypes/
class StructFieldsFromTypeHints(type(LittleEndianStructure)):
    def __new__(cls, name, bases, namespace):
        annotations = _annotations_from_namespace(cls, namespace)
        namespace["_fields_"] = list(annotations.items())
        if "_pack_" not in namespace:
            namespace["_pack_"] = 8 # Packing Alignment Windows Default 8
        return type(LittleEndianStructure).__new__(cls, name, bases, namespace)

# Union Meta Class
class UnionFieldsFromTypeHints(type(LittleEndianUnion)):
    def __new__(cls, name, bases, namespace):
        annotations = _annotations_from_namespace(cls, namespace)
        namespace["_fields_"] = list(annotations.items())
        namespace["_pack_"] = 8 # Packing Alignment Windows Default 8
        return type(LittleEndianUnion).__new__(cls, name, bases, namespace)
    
@dataclass_transform(eq_default=False)
class AnnotateInit: ...

class UcStructure(AnnotateInit, LittleEndianStructure):

    def write(self, uc: Uc, address: int):
        uc.mem_write(address, bytes(self))
        return self
    
    @classmethod
    def read(cls, uc: Uc, address: int) -> Self:
        data = uc.mem_read(address, sizeof(cls))
        return cls.from_buffer_copy(data)

_T = TypeVar("T")

class OSVersionSelector(NamedTuple):
    major: int = ...
    minor: int = ...
    build: int = ...

@dataclass
class FieldProperties:
    typename: str = ...
    name: str = ...
    field_type: type = ...
    max_version: OSVersionSelector = OSVersionSelector()
    min_version: OSVersionSelector = OSVersionSelector()
    arch: int = ...
    lookup: Mapping[int, str] = dataclasses.field(default_factory=dict)

    def split_arched(self):
        if get_origin(self.field_type) is ARCHED:
            arch32, arch64 = get_args(self.field_type)
            if self.arch is ...:
                second_field = _copy.copy(self)

                self.arch = 32
                self.field_type = arch32

                second_field.arch = 64
                second_field.field_type = arch64
                
                return (self, second_field)
            elif self.arch == 32:
                self.field_type = arch32
                return (self,)
            elif self.arch == 64:
                self.field_type = arch64
                return (self,)
        else:
            return (self,)

    @classmethod
    def from_function(cls, function: Callable[...]):
        keys = {'name': function.__name__}

        returnType: type = get_type_hints(function).get("return", None)

        if returnType and not isinstance(returnType, str):
            keys['field_type'] = returnType
            keys['typename'] = (function.__annotations__ or {}).get("return", returnType.__name__)

        keys |= function.__kwdefaults__ or {}

        keys['max_version'] = OSVersionSelector(*keys.get('max_version', tuple()))
        keys['min_version'] = OSVersionSelector(*keys.get('min_version', tuple()))

        return cls(**keys)

def typeof(type: type[_T]) -> Callable[..., _T]:
    def _set_type(func: Union[Callable[...], FieldProperties]):
        if not isinstance(func, FieldProperties):
            func = FieldProperties.from_function(func)
        func.field_type = type
        return func
    return _set_type

@overload
def max_version(major: int = ..., minor: int = ..., build: int = ...) -> Callable[[Callable[..., _T]], _T]: ...

@overload
def max_version(max_version: Union[OSVersionSelector, tuple[int,int,int]]) -> Callable[[Callable[..., _T]], _T]: ...

def max_version(major: int = ..., minor: int = ..., build: int = ...) -> Callable[[Callable[..., _T]], _T]:
    if isinstance(major, tuple):
        return max_version(*major)
    def _max_version(func):
        if not isinstance(func, FieldProperties):
            func = FieldProperties.from_function(func)
        func.max_version = OSVersionSelector(major=major, minor=minor, build=build)
        return func
    return _max_version

@overload
def min_version(major: int = ..., minor: int = ..., build: int = ...) -> Callable[[Callable[..., _T]], _T]: ...

@overload
def min_version(min_version: Union[OSVersionSelector, tuple[int,int,int]]) -> Callable[[Callable[..., _T]], _T]: ...

def min_version(major: int = ..., minor: int = ..., build: int = ...) -> Callable[[Callable[..., _T]], _T]:
    if isinstance(major, tuple):
        return min_version(*major)
    def _max_version(func):
        if not isinstance(func, FieldProperties):
            func = FieldProperties.from_function(func)
        func.max_version = OSVersionSelector(major=major, minor=minor, build=build)
        return func
    return _max_version

def arch(arch: Literal[32, 64]) -> Callable[[Callable[..., _T]], _T]:
    def _arch(func):
        if not isinstance(func, FieldProperties):
            func = FieldProperties.from_function(func)
        func.arch = arch
        return func
    return _arch

def named(name: str) -> Callable[[Callable[..., _T]], _T]:
    def _set_name(func):
        if not isinstance(func, FieldProperties):
            func = FieldProperties.from_function(func)
        func.name = name
        return func
    return _set_name

def typename(typename: str) -> Callable[[Callable[..., _T]], _T]:
    def _typename(func):
        if not isinstance(func, FieldProperties):
            func = FieldProperties.from_function(func)
        func.typename = typename
        return func
    return _typename

def lookup(lookup: Mapping[int, str]) -> Callable[[Callable[..., _T]], _T]:
    def _lookup(func):
        if not isinstance(func, FieldProperties):
            func = FieldProperties.from_function(func)
        func.lookup = lookup
        return func
    return _lookup

class _VersionedAnnotationDict(dict):
    def __init__(self, versioneddict: _VersionedDict, iterable):
        super().__init__(iterable)
        self.versioneddict = versioneddict

    def __setitem__(self, name, annotation):
        # NOTE: This works under the assumption that annotations are set after the field value, which might change
        if field := self.versioneddict.original_names.get(name):
            if field.typename is ...:
                field.typename = annotation
            if field.field_type is ...:
                if module := self.versioneddict.get("__module__"):
                    glob = sys.modules[module].__dict__
                else:
                    glob = {}
                field.field_type = eval(annotation, glob, self.versioneddict | self.versioneddict.original_names)
        return super().__setitem__(name, annotation)

class _VersionedDict(dict[str, FieldProperties]):

    def __init__(self):
        from collections import Counter
        super().__init__()
        self.fieldcounts: Counter[str] = Counter()
        self.original_names: dict[str, FieldProperties] = {}

    def __setitem__(self, name, field):
        if name == "__annotations__":
            return super().__setitem__(name, _VersionedAnnotationDict(self, field))
        if not isinstance(field, FieldProperties):
            return super().__setitem__(name, field)

        self.original_names[name] = field

        if field.name is ...:
            field.name = name
        else:
            name = field.name

        count = self.fieldcounts[name]
        self.fieldcounts[name] = count + 1

        return super().__setitem__(f"$|#{count}|{name}", field)

    def update(self, fields, /, **morefields):
        try:
            for name in fields.keys():
                self[name] = fields[name]
        except AttributeError:
            for name, value in fields:
                self[name] = value
        for name, value in morefields.items():
            self[name] = value

class _VersionedMeta(type(LittleEndianStructure)):

    @classmethod
    def __prepare__(metacls, name, bases, /, **kwds):
        return _VersionedDict()

    def __new__(cls, name, bases, namespace: dict[str, Any], /, **kwds):

        annotations = _annotations_from_namespace(cls, namespace)
        annotation_names = namespace.get("__annotations__", {})

        unordered_fields: dict[str, list[FieldProperties]] = {}

        for f_name, field in namespace.copy().items():
            if not isinstance(field, FieldProperties):
                continue

            if field.name is ...:
                field.name = f_name

            if field.field_type is ...:
                field.field_type = annotations[field.name]

            if field.typename is ...:
                field.typename = annotation_names[field.name]

            if field.name not in unordered_fields:
                unordered_fields[field.name] = []

            unordered_fields[field.name].extend(field.split_arched())
            del namespace[f_name]

        ordered_fields: list[FieldProperties] = []

        # Add fields from base classes
        for base in bases:
            if isinstance(base, cls):
                ordered_fields.extend(base._versioned_fields)

        for f_name, f_type in annotations.items():
            if f_name in unordered_fields:
                ordered_fields.extend(unordered_fields[f_name])
            else:
                ordered_fields.extend(FieldProperties(typename=annotation_names[f_name], name=f_name, field_type=f_type).split_arched())

        namespace["_versioned_fields"] = ordered_fields

        new_class = super().__new__(cls, name, bases, namespace, **kwds)
        return new_class

    def __call__(self, *args, **kwds) -> Self:
        structure = self._getstruct()
        return super(type(LittleEndianStructure), structure).__call__(*args, **kwds)

    def _getstruct(self) -> Self:
        if getattr(self, "_built", False):
            return super()
        osMajor, osMinor, osBuild = giveOsMajorMinorVersions()
        osBuild = int(osBuild, base=16)
        
        return self._buildstruct(getArch(), osMajor, osMinor, osBuild)

    def sizeof(self):
        return _original_sizeof(self._getstruct())

    @override
    def from_buffer_copy(self, buffer, offset = 0):
        return self._getstruct().from_buffer_copy(buffer, offset)

    @override
    def from_buffer(self, obj, offset = 0):
        return self._getstruct().from_buffer(obj, offset)

    @override
    def from_param(self, value):
        return self._getstruct().from_param(value)

    @override
    def from_address(self, value):
        return self._getstruct().from_address(value)

    @functools.lru_cache(5)
    def _buildstruct(self, arch: Literal[32,64], osMajor: int, osMinor: int, osBuild: int):
        from operator import attrgetter, le, eq, ge
        self._versioned_fields: list[FieldProperties]

        def match_or_ellipse(val: _T, comparison: Callable[[_T, _T], bool], field, attr: str):
            target = attrgetter(attr)(field)
            return target is ... or comparison(val, target)

        def matchesVersion(field: FieldProperties):
            if not match_or_ellipse(arch, eq, field, "arch"):
                return False
            
            if not match_or_ellipse(osMajor, le, field, "max_version.major"):
                return False

            if not match_or_ellipse(osMajor, ge, field, "min_version.major"):
                return False

            if not match_or_ellipse(osMinor, le, field, "max_version.minor"):
                return False

            if not match_or_ellipse(osMinor, ge, field, "min_version.minor"):
                return False

            if not match_or_ellipse(osBuild, le, field, "max_version.build"):
                return False
        
            if not match_or_ellipse(osBuild, ge, field, "min_version.build"):
                return False

            return True

        struct_types = []
        struct_fields = []
        struct_lookups = {}

        for index, field in enumerate(_field for _field in self._versioned_fields if matchesVersion(_field)):
            f_type = field.field_type
            if issubclass(f_type, ctypes.Array):
                if isinstance(f_type._type_, _VersionedMeta):
                    f_type = f_type._type_._buildstruct(arch, osMajor, osMinor, osBuild) * f_type._length_

            if isinstance(f_type, _VersionedMeta):
                f_type = f_type._buildstruct(arch, osMajor, osMinor, osBuild)

            struct_fields.append((field.name, f_type))
            struct_types.append(field.typename)
            if field.lookup:
                struct_lookups[index] = field.lookup

        class Built(self):
            _built = True
            _pack_ = getattr(self, "_pack_", 8)
            _fields_ = struct_fields
            types = struct_types
            lookUps = struct_lookups

        name_addon = f"_{self.__name__}_x{arch}_{osMajor}.{osMinor}-{osBuild}"

        Built.__name__ += name_addon
        Built.__qualname__ += name_addon

        return Built


class VersionedStructure(UcStructure, metaclass=_VersionedMeta):
    @override
    @classmethod
    def read(cls, uc: Uc, address: int):
        data = uc.mem_read(address, cls.sizeof())
        return cls.from_buffer_copy(data)

_CData = TypeVar("T", bound=typing.Union[_SimpleCData,Structure])

class StructResultText(str):
    def __new__(cls, text, resultValue=None):
        value = str.__new__(cls, text)
        value.resultValue = resultValue
        return value

    def __str__(self):
        return self


class ptr(Generic[_CData]):
    value: typing.Union[_CData, None]
    def __init__(self, uc: Uc, address: int, type: type[_CData]):
        self.uc = uc
        self.address = address
        self.type = type
        self.value = None
        pass

    def __enter__(self) -> _CData:
        self.value = None if self.address == 0 else self.type.from_buffer_copy(self.uc.mem_read(self.address, sizeof(self.type)))
        return self.value
    
    def __exit__(self, exc_type, exc, tb):
        if self.address != 0 and self.value is not None:
            self.uc.mem_write(self.address, bytes(self.value))

# Helpers
def readStringBytes(uc, address, unit):
    data = bytearray()
    terminator = bytes(unit)
    read = uc.mem_read
    standard = (getattr(uc, 'beastStandardMemory', False) and
                getattr(read, '__func__', None) is Uc.mem_read)
    while True:
        current = address + len(data)
        size = min(128, 4096 - (current & 4095))
        size -= size % unit
        if standard and size > unit and 0 <= current < (1 << 64):
            end = current + size
            devices = getattr(uc, '_mmio_callbacks', None)
            hosts = getattr(uc, 'beastHostRanges', None)
            ordinary = False
            if isinstance(devices, dict) and hosts is not None:
                try:
                    ordinary = ((not devices or not any(current < hi and lo < end for lo, hi in devices)) and
                                (not hosts or not any(current < hi and lo < end for lo, hi in hosts)))
                except (TypeError, ValueError):
                    pass
            if ordinary:
                try:
                    block = read(current, size)
                except UcError:
                    block = None
                if block is not None:
                    offset = block.find(terminator)
                    while unit == 2 and offset >= 0 and offset % 2:
                        offset = block.find(terminator, offset + 1)
                    if offset >= 0:
                        data.extend(block[:offset])
                        return data
                    data.extend(block)
                    continue
        for offset in range(0, max(size, unit), unit):
            value = read(current + offset, unit)
            if value == terminator:
                return data
            data.extend(value)


def read_string(uc: Uc, address: int, raw = False):
    data = readStringBytes(uc, address, 1)
    return data.decode('latin-1') if data or raw else '[NULL]'


def read_unicode(uc: Uc, address: int, raw = False):
    data = readStringBytes(uc, address, 2)
    return data.decode('utf-16le', errors='replace') if data or raw else '[NULL]'

def buildPtrString(pointer, val):
    return hex(pointer) + " -> " + hex(val)

def getPointerVal(uc: Uc, pointer: int):
    val = uc.mem_read(pointer, 4)
    return unpack('<I', val)[0]
    
def getLookUpVal(search: int, dictionary: 'dict[int,str]', flags=False):
    if search in dictionary:
        return dictionary[search]
    if not flags:
        return hex(search)
    remaining = search
    values = []
    entries = sorted(((bin(value).count('1'), -index, value, name) for index, (value, name) in enumerate(dictionary.items()) if isinstance(value, int) and value > 0), reverse=True)
    for bitCount, order, value, name in entries:
        if isinstance(value, int) and value > 0 and remaining & value == value:
            values.append(name)
            remaining &= ~value
    if remaining or not values:
        values.append(hex(remaining))
    return ' | '.join(values)


def makeStructVals(uc: Uc, struct, address: int):
    pTypes = struct.types
    try: # Until Names Param is removed
        pNames = struct.names
    except:
        try:
            pNames = list(struct.__slots__)
        except:
            try:
                pNames = list(struct.__annotations__.keys())
            except:
                pNames = [field[0] for field in struct._fields_]
    lookUps = struct.lookUps
    pVals = []
    for name in pNames:
        try:
            try:
                value = getattr(struct, name)
            except:
                value = '' # Empty String if Value Not Found
            if "_Array_" in str(value):
                value = value[:]
            elif "emu_helpers.structures" in str(value): 
                value = makeSubStructVals(uc,value)
            pVals.append(value)
        except Exception as e:
            
            print (e, traceback.format_exc())

    # print(len(pVals), len(pTypes))
    # print (pVals)
    # print(pTypes)
    for i in range(len(pTypes)):
        if i in lookUps:
            pVals[i] = getLookUpVal(pVals[i],lookUps[i])
        elif type(pVals[i]) == tuple:
            pVals[i] = pVals[i]
        elif "STR" in pTypes[i]:  # finding ones with string
            try:
                if "WSTR" in pTypes[i]:
                    pVals[i] = read_unicode(uc, pVals[i])
                else:
                    pVals[i] = read_string(uc, pVals[i])
            except:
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
                pointerVal = getPointerVal(uc, pVals[i])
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
            try:
                pVals[i] = hex(pVals[i])
            except:
                pVals[i] = makeStructFieldValue(uc, pVals[i])
                if pVals[i][0:2] == "b'": # Clean Up CHAR Strings
                    pVals[i] = pVals[i][2:]
                    if pVals[i][-1] == "'":
                        pVals[i] = pVals[i][:-1]
                if len(pVals[i]) == 0:
                    pVals[i] = "[NULL]"
                # If fail then Param is Probably String and Just Display value

    pVals = [makeStructFieldValue(uc, value) if isinstance(value, list) else value for value in pVals]

    # zipped = tuple(zip(pTypes, pNames, pVals))
    
    return (pTypes, pNames, pVals, hex(address))


def makeSubStructVals(uc: Uc, struct):
    pTypes = struct.types
    try: # Until Names Param is removed
        pNames = struct.names
    except:
        try:
            pNames = list(struct.__slots__)
        except:
            try:
                pNames = list(struct.__annotations__.keys())
            except:
                pNames = [field[0] for field in struct._fields_]
    lookUps = struct.lookUps
    pVals = []
    for name in pNames:
        try:
            value = getattr(struct, name)
        except:
            pass
        if "_Array_" in str(value):
            value = value[:]
        elif "emu_helpers.structures" in str(value): # Needed for Additonal Nested Structures
            value = makeSubStructValsString(uc,value)
        pVals.append(value)

    for i in range(len(pTypes)):
        if i in lookUps:
            pVals[i] = getLookUpVal(pVals[i],lookUps[i])
        elif "STR" in pTypes[i]:  # finding ones with string
            try:
                if "WSTR" in pTypes[i]:
                    pVals[i] = read_unicode(uc, pVals[i])
                else:
                    pVals[i] = read_string(uc, pVals[i])
            except:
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
                pointerVal = getPointerVal(uc, pVals[i])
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
            try:
                pVals[i] = hex(pVals[i])
            except:
                pVals[i] = makeStructFieldValue(uc, pVals[i])
                # If fail then Param is Probably String and Just Display value

    pVals = [makeStructFieldValue(uc, value) if isinstance(value, list) else value for value in pVals]

    # zipped = tuple(zip(pTypes, pNames, pVals))
    
    return (pTypes, pNames, pVals)


def makeSubStructValsString(uc: Uc, struct):
    pTypes = struct.types
    try: # Until Names Param is removed
        pNames = struct.names
    except:
        try:
            pNames = list(struct.__slots__)
        except:
            pNames = list(getattr(struct, '__annotations__', {})) or [field[0] for field in getattr(struct, '_fields_', ())]
    lookUps = struct.lookUps
    pVals = []
    for name in pNames:
        try:
            value = getattr(struct, name)
        except:
            pass
        if "_Array_" in str(value):
            value = value[:]
        elif "emu_helpers.structures" in str(value): # Needed for Additonal Nested Structures
            value = makeSubStructValsString(uc,value)
        pVals.append(value)

    for i in range(len(pTypes)):
        if i in lookUps:
            pVals[i] = getLookUpVal(pVals[i],lookUps[i])
        elif "STR" in pTypes[i]:  # finding ones with string
            try:
                if "WSTR" in pTypes[i]:
                    pVals[i] = read_unicode(uc, pVals[i])
                else:
                    pVals[i] = read_string(uc, pVals[i])
            except:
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
                pointerVal = getPointerVal(uc, pVals[i])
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
            try:
                pVals[i] = hex(pVals[i])
            except:
                pVals[i] = makeStructFieldValue(uc, pVals[i])
                # If fail then Param is Probably String and Just Display value

    pVals = [makeStructFieldValue(uc, value) if isinstance(value, list) else value for value in pVals]

    # zipped = tuple(zip(pTypes, pNames, pVals))
    red ='\u001b[31;1m'
    gre = '\u001b[32;1m'
    yel = '\u001b[33;1m'
    blu = '\u001b[34;1m'
    mag = '\u001b[35;1m'
    cya = '\u001b[36;1m'
    whi = '\u001b[37m'
    res = '\u001b[0m'
    res2 = '\u001b[0m'

    stringForm = yel + "{"
    for t, n, v in zip(pTypes, pNames, pVals):
        stringForm += f"{gre}{t} {n}: {whi}{v}{yel}, "
    if stringForm[-1] == " ":
        stringForm = stringForm[:-1]
    if stringForm[-1] == ",":
        stringForm = stringForm[:-1]
    stringForm += yel + "}"

    # return (pTypes, pNames, pVals)
    return StructResultText(stringForm, (pTypes, pNames, pVals))


def makeStructFieldValue(uc, value):
    if isinstance(value, list):
        items = []
        for item in value:
            if "emu_helpers.structures" in str(item):
                try:
                    items.append(makeSubStructValsString(uc, item))
                except Exception:
                    items.append(str(item))
            elif isinstance(item, ctypes.Array):
                items.append(makeStructFieldValue(uc, item[:]))
            elif isinstance(item, list):
                items.append(makeStructFieldValue(uc, item))
            else:
                items.append(item)
        return StructResultText(str(value), items)
    return str(value)

