from __future__ import annotations
from copy import deepcopy
from dataclasses import dataclass
from typing import Callable
from uuid import UUID

S_OK = 0x00000000
E_NOINTERFACE = 0x80004002
E_POINTER = 0x80004003
IID_IUNKNOWN = "00000000-0000-0000-c000-000000000046"

MEM_READ, MEM_WRITE, MEM_EXEC = 1, 2, 4

def printHi():
    print ("\n\nhello!!\n\n]n")
@dataclass(frozen=True)
class ComMethod:
    name: str
    pTypes: tuple[str, ...]
    pNames: tuple[str, ...]
    handler: Callable
    returnType: str = "HRESULT"

    def __post_init__(self):
        object.__setattr__(self, "pTypes", tuple(self.pTypes))
        object.__setattr__(self, "pNames", tuple(self.pNames))
        object.__setattr__(self, "dwordSlots", tuple(
            i for i, kind in enumerate(self.pTypes, 1)
            if kind in ("LONG", "ULONG", "INT", "UINT", "DWORD", "BOOL", "HRESULT", "LCID", "DISPID")))
        if not self.name or len(self.pTypes) != len(self.pNames) or not callable(self.handler):
            raise ValueError("COM method needs a name, matching parameter lists, and a handler")
        if self.returnType not in ("HRESULT", "ULONG", "UINT", "DWORD", "BOOL", "VOID", "PVOID", "SIZE_T", "INT"):
            raise ValueError("Not supported yet...")

    def arguments(self, arch, values):
        if arch == 64 and self.dwordSlots:
            values = list(values)
            for slot in self.dwordSlots:
                values[slot] &= 0xFFFFFFFF
        return values


class ComMemoryError(RuntimeError):
    def __init__(self, address, size, access, reason="invalid guest memory"):
        self.address, self.size, self.access = int(address), int(size), access
        super().__init__(f"COM {access} at {self.address:#x}, size={self.size:#x}: {reason}")


class ComRuntime:
    def __init__(self, uc, arch: int, allocateRegion: Callable, runtimeThunkNames: dict,
                 arenaSize: int = 0x10000):
        if arenaSize < 0x1000 or arenaSize % 0x1000:
            raise ValueError("COM arena size must be a positive page multiple")
        self.uc, self.arch = uc, arch
        self.ptrSize, self.ptrMax = arch // 8, (1 << arch) - 1
        self.runtimeThunkNames = runtimeThunkNames
        self.arenaSize = arenaSize
        self.dataBase = int(allocateRegion("__com_data", arenaSize))
        self.thunkBase = int(allocateRegion("__com_thunks", arenaSize))
        for base in (self.dataBase, self.thunkBase):
            if base <= 0 or base % 0x1000 or base + arenaSize - 1 > self.ptrMax:
                raise ValueError("Allocator returned an invalid COM arena for this architecture")
        if max(self.dataBase, self.thunkBase) < min(self.dataBase, self.thunkBase) + arenaSize:
            raise ValueError("COM data and thunk arenas overlap")
        self.uc.mem_map(self.dataBase, arenaSize, MEM_READ | MEM_WRITE)
        self.uc.mem_map(self.thunkBase, arenaSize, MEM_READ | MEM_EXEC)
        self.dataNext = self.dataBase
        self.thunkNext = self.thunkBase
        self.nextObjectId = 1
        self.interfaces, self.objects, self.views, self.thunks = {}, {}, {}, {}
        self.externalLocks, self.serverLibraries = {}, {}
        self.detached = False
        self.registerInterface(IID_IUNKNOWN, "IUnknown", (
            ComMethod("QueryInterface", ("REFIID", "void **"), ("riid", "ppvObject"), ComRuntime.queryInterface),
            ComMethod("AddRef", (), (), ComRuntime.addRef, "ULONG"),
            ComMethod("Release", (), (), ComRuntime.release, "ULONG"),
        ), baseIid=None)

    @staticmethod
    def iidBytes(iid) -> bytes:
        if isinstance(iid, (bytes, bytearray)):
            if len(iid) != 16:
                raise ValueError("A COM IID must contain exactly 16 bytes")
            return bytes(iid)
        return UUID(str(iid)).bytes_le

    def reserveData(self, size: int) -> int:
        if self.detached:
            raise RuntimeError("COM runtime is detached")
        if size <= 0:
            raise ValueError("COM allocation size must be positive")
        address = (self.dataNext + self.ptrSize - 1) & ~(self.ptrSize - 1)
        if address + size > self.dataBase + self.arenaSize:
            raise MemoryError("COM data arena exhausted")
        self.uc.mem_write(address, bytes(size))
        self.dataNext = address + size
        return address

    def registerClass(self, clsid, factory, contexts=5):
        if not callable(factory) or not contexts & 0x17:
            raise ValueError('COM class needs a callable factory and supported activation context')
        if not hasattr(self, 'classFactories'):
            self.classFactories = {}
        self.classFactories[self.iidBytes(clsid)] = (factory, contexts)

    def createClass(self, clsid, outer, contexts, iid):
        if outer:
            return 0x80040110, 0
        if getattr(self, 'serverSuspended', False):
            contexts &= ~0x14
        identifier = self.iidBytes(clsid)
        entry = getattr(self, 'classFactories', {}).get(identifier)
        if entry is None and identifier == self.iidBytes('4590f811-1d3a-11d0-891f-00aa004b2e24'):
            from .emuSubsystems import LocalWmi
            self.registerClass(identifier, LocalWmi.createLocator, contexts=1)
            entry = self.classFactories[identifier]
        if entry is None:
            from .registry import RegistryClassesKey
            if identifier in RegistryClassesKey.xmlDocumentClassIds:
                from .emuSubsystems import MsxmlDom
                self.registerClass(identifier, MsxmlDom.create, contexts=1)
                entry = self.classFactories[identifier]
        if entry is None or not entry[1] & contexts:
            return 0x80040154, 0
        pointer = entry[0](self)
        item = self.getObject(pointer)
        result = item['interfaces'].get(self.iidBytes(iid), 0)
        if not result:
            self.release(item, [])
            return 0x80004002, 0
        return 0, result
    def registerInterface(self, iid, name: str, methods=(), baseIid=IID_IUNKNOWN):
        iid = self.iidBytes(iid)
        if self.detached or iid in self.interfaces:
            raise ValueError("COM interface is already registered or runtime is detached")
        if not name or any(item["name"] == name for item in self.interfaces.values()):
            raise ValueError("COM interface names must be nonempty and unique")
        methods = tuple(methods)
        if not all(isinstance(method, ComMethod) for method in methods):
            raise TypeError("Each method must be a ComMethod")
        if baseIid is None:
            if iid != self.iidBytes(IID_IUNKNOWN) or len(methods) != 3:
                raise ValueError("Only IUnknown can be a root interface")
            baseMethods, baseThunks, lineage = (), (), ()
        else:
            parent = self.interfaces[self.iidBytes(baseIid)]
            baseMethods, baseThunks, lineage = parent["methods"], parent["thunkVas"], parent["lineage"]
        names = [method.name for method in baseMethods + methods]
        if len(set(names)) != len(names):
            raise ValueError("Methods must not replace inherited slots")
        if self.thunkNext + 16 * len(methods) > self.thunkBase + self.arenaSize:
            raise MemoryError("COM thunk arena exhausted")
        vtableVa = self.reserveData(self.ptrSize * len(names))
        thunkVas = list(baseThunks)
        for method in methods:
            thunkVa = self.thunkNext
            self.uc.mem_write(thunkVa, b"\xcc" * 16)
            label = f"{name}::{method.name}"
            self.thunks[thunkVa] = {"iid": iid, "method": method, "label": label}
            self.runtimeThunkNames[thunkVa] = label
            self.thunkNext += 16
            thunkVas.append(thunkVa)
        self.uc.mem_write(vtableVa, b"".join(va.to_bytes(self.ptrSize, "little") for va in thunkVas))
        self.interfaces[iid] = {"name": name, "vtableVa": vtableVa,
                                "methods": baseMethods + methods, "thunkVas": tuple(thunkVas),
                                "lineage": (iid,) + lineage}
        return vtableVa

    def createObject(self, primaryIid=IID_IUNKNOWN, extraIids=(), data=None, onDestroy=None) -> int:
        if onDestroy is not None and not callable(onDestroy):
            raise TypeError("COM destructor must be callable or None")
        primaryIid = self.iidBytes(primaryIid)
        supported = dict.fromkeys((self.iidBytes(IID_IUNKNOWN),))
        for iid in (primaryIid,) + tuple(self.iidBytes(value) for value in extraIids):
            supported.update(dict.fromkeys(self.interfaces[iid]["lineage"]))
        data = deepcopy({} if data is None else data)
        base = self.reserveData(len(supported) * self.ptrSize)
        objectId = self.nextObjectId
        interfaceVas = {}
        for index, iid in enumerate(supported):
            interfaceVa = base + index * self.ptrSize
            self.uc.mem_write(interfaceVa, self.interfaces[iid]["vtableVa"].to_bytes(self.ptrSize, "little"))
            interfaceVas[iid] = interfaceVa
            self.views[interfaceVa] = (objectId, iid)
        self.objects[objectId] = {"id": objectId, "refCount": 1,
                                  "interfaces": interfaceVas, "data": data, "onDestroy": onDestroy}
        self.nextObjectId += 1
        return interfaceVas[primaryIid]

    def getObject(self, interfaceVa: int) -> dict:
        view = self.views.get(interfaceVa)
        if self.detached or view is None:
            raise ComMemoryError(interfaceVa, self.ptrSize, "read", "not a live COM interface")
        return self.objects[view[0]]

    def checkMemory(self, address: int, size: int, permission: int):
        access = "write" if permission == MEM_WRITE else "read"
        end = address + size
        if size < 0 or address <= 0 or end - 1 > self.ptrMax:
            raise ComMemoryError(address, size, access)
        cursor = address
        for low, high, permissions in sorted(self.uc.mem_regions()):
            if low > cursor:
                break
            if low <= cursor <= high:
                if not permissions & permission:
                    break
                cursor = min(end, high + 1)
                if cursor == end:
                    return
        raise ComMemoryError(address, size, access)

    def readMemory(self, address: int, size: int) -> bytes:
        self.checkMemory(address, size, MEM_READ)
        return bytes(self.uc.mem_read(address, size))

    def writeMemory(self, address: int, data: bytes):
        self.checkMemory(address, len(data), MEM_WRITE)
        self.uc.mem_write(address, bytes(data))

    def writePointer(self, address: int, value: int):
        self.writeMemory(address, value.to_bytes(self.ptrSize, "little"))

    def queryInterface(self, objectState: dict, args: list[int]) -> int:
        riid, ppvObject = args
        if not ppvObject:
            return E_POINTER
        self.writePointer(ppvObject, 0)
        iid = self.readMemory(riid, 16)
        target = objectState["interfaces"].get(iid)
        if target is None:
            return E_NOINTERFACE
        if objectState["refCount"] == 0xFFFFFFFF:
            raise OverflowError("COM reference-count overflow")
        self.addRef(objectState, [])
        self.writePointer(ppvObject, target)
        return S_OK

    def addRef(self, objectState: dict, args: list[int]) -> int:
        if objectState["refCount"] == 0xFFFFFFFF:
            raise OverflowError("COM reference-count overflow")
        if "refCountAddress" in objectState:
            self.writeMemory(objectState["refCountAddress"], (objectState["refCount"] + 1).to_bytes(4, "little"))
        objectState["refCount"] += 1
        return objectState["refCount"]

    def release(self, objectState: dict, args: list[int]) -> int:
        if "refCountAddress" in objectState:
            self.writeMemory(objectState["refCountAddress"], (objectState["refCount"] - 1).to_bytes(4, "little"))
        objectState["refCount"] -= 1
        count = objectState["refCount"]
        if count == 0:
            for interfaceVa in objectState["interfaces"].values():
                self.views.pop(interfaceVa, None)
            del self.objects[objectState["id"]]
            if objectState["onDestroy"] is not None:
                objectState["onDestroy"](self, objectState)
        return count

    def dispatch(self, thunkVa: int, pVals) -> int:
        record = self.thunks[thunkVa]
        method = record["method"]
        if len(pVals) != len(method.pTypes) + 1:
            raise ValueError(f"Wrong argument count for {record['label']}")
        return self.invoke(record, method.arguments(self.arch, pVals))

    def invoke(self, record, pVals):
        method = record["method"]
        thisVa = int(pVals[0])
        objectState = self.getObject(thisVa)
        viewIid = self.views[thisVa][1]
        if record["iid"] not in self.interfaces[viewIid]["lineage"]:
            raise ComMemoryError(thisVa, self.ptrSize, "read", "method does not belong to this interface")
        result = method.handler(self, objectState, list(pVals[1:]))
        if not isinstance(result, int):
            raise TypeError(f"{record['label']} must return an integer")
        width = self.arch if method.returnType in ("PVOID", "SIZE_T") else 32
        return result & ((1 << width) - 1)


    def saveState(self) -> dict:
        return {"objectContext": getattr(self,"comObjectContext",0), "externalLocks": dict(self.externalLocks), "serverLibraries": deepcopy(self.serverLibraries),
                "identity": (self.arch, self.dataBase, self.thunkBase),
                "comSecurity": getattr(self, "comSecurity", None), "objects": deepcopy(self.objects), "views": dict(self.views),
                "interfaces": dict(self.interfaces), "thunks": dict(self.thunks),
                "dataNext": self.dataNext, "thunkNext": self.thunkNext,
                "nextObjectId": self.nextObjectId, "classFactories": dict(getattr(self, "classFactories", {})), "serverReferences": getattr(self, "serverReferences", 0), "serverSuspended": getattr(self, "serverSuspended", False)}



    def restoreState(self, state: dict):
        if self.detached or state["identity"] != (self.arch, self.dataBase, self.thunkBase):
            raise ValueError("Snapshot belongs to a different COM runtime")
        for va, record in self.thunks.items():
            if self.runtimeThunkNames.get(va) == record["label"]:
                del self.runtimeThunkNames[va]
        self.objects, self.views = deepcopy(state["objects"]), dict(state["views"])
        self.interfaces, self.thunks = dict(state["interfaces"]), dict(state["thunks"])
        self.dataNext, self.thunkNext = state["dataNext"], state["thunkNext"]
        self.comObjectContext = state.get("objectContext",0)
        self.externalLocks = dict(state.get("externalLocks", {}))
        self.serverLibraries = deepcopy(state.get("serverLibraries", {}))
        self.nextObjectId = state["nextObjectId"]
        self.classFactories = dict(state.get("classFactories", {}))
        self.comSecurity = state.get("comSecurity")
        self.serverReferences = state.get("serverReferences", 0)
        self.serverSuspended = state.get("serverSuspended", False)
        for va, record in self.thunks.items():
            self.runtimeThunkNames[va] = record["label"]

    def detach(self):
        for va, record in self.thunks.items():
            if self.runtimeThunkNames.get(va) == record["label"]:
                del self.runtimeThunkNames[va]
        self.interfaces.clear()
        self.objects.clear()
        self.views.clear()
        self.thunks.clear()
        self.classFactories = {}
        self.serverReferences = 0
        self.serverSuspended = False
        self.comSecurity = None
        self.externalLocks.clear()
        self.serverLibraries.clear()
        self.detached = True


def readDeviceValue(runtime, objectState, args):
    pValue = args[0]
    runtime.writeMemory(pValue, int(objectState["data"]["value"]).to_bytes(4, "little"))
    return 0
