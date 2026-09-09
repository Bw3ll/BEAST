from struct import pack
import traceback

from .comHelper import ComMethod, E_NOINTERFACE, E_POINTER, IID_IUNKNOWN, S_OK

E_NOTIMPL = 0x80004001
DXGI_ERROR_NOT_FOUND = 0x887A0002
DXGI_ERROR_UNSUPPORTED = 0x887A0004
DXGI_ERROR_INVALID_CALL = 0x887A0001
IID_IDXGIFACTORY2 = "50c83a1c-e072-4c48-87b0-3630fa36a6d0"
IID_IDXGIOBJECT = "aec22fb8-76f3-4639-9be0-28eb43a67a2e"
IID_IDXGIFACTORY = "7b7166ec-21c7-44ae-b21a-c9ae321ae369"
IID_IDXGIFACTORY1 = "770aae78-f26f-4dba-a829-253c83d1b387"
IID_IDXGIADAPTER = "2411e7e1-12ac-4ccf-bd14-9798e8534dc0"
IID_IDXGIADAPTER1 = "29038f61-3839-4626-91fd-086879011a05"
IID_IDXGIADAPTER2 = "0aa1ae0a-fa0e-4b84-8644-e05ff8e5acb5"
IID_IDXGIOUTPUT = "ae02eedb-c735-4690-8d52-5a8dc20213aa"

def dxgiNotImplemented(runtime, objectState, args):
    return E_NOTIMPL


def dxgiGetPrivateData(runtime, objectState, args):
    nameVa, sizeVa, dataVa = args
    if sizeVa:
        runtime.writeMemory(sizeVa, pack("<I", 0))
    return DXGI_ERROR_NOT_FOUND


def dxgiGetParent(runtime, objectState, args):
    riidVa, ppParentVa = args
    if not ppParentVa:
        return E_POINTER
    runtime.writePointer(ppParentVa, 0)
    parentVa = int(objectState["data"].get("parentVa", 0))
    if not riidVa:
        return E_POINTER
    if not parentVa or parentVa not in runtime.views:
        return E_NOINTERFACE
    requestedIid = runtime.readMemory(riidVa, 16)
    parentState = runtime.getObject(parentVa)
    targetVa = parentState["interfaces"].get(requestedIid)
    if targetVa is None:
        return E_NOINTERFACE
    runtime.addRef(parentState, [])
    runtime.writePointer(ppParentVa, targetVa)
    return S_OK


def dxgiMakeWindowAssociation(runtime, objectState, args):
    windowHandle, flags = args
    objectState["data"]["windowHandle"] = int(windowHandle)
    objectState["data"]["windowFlags"] = int(flags)
    return S_OK


def dxgiGetWindowAssociation(runtime, objectState, args):
    windowHandleVa = args[0]
    if not windowHandleVa:
        return E_POINTER
    runtime.writePointer(windowHandleVa, int(objectState["data"].get("windowHandle", 0)))
    return S_OK


def dxgiCreateSwapChain(runtime, objectState, args):
    deviceVa, descVa, ppSwapChainVa = args
    if not ppSwapChainVa:
        return E_POINTER
    runtime.writePointer(ppSwapChainVa, 0)
    return DXGI_ERROR_UNSUPPORTED


def dxgiCreateSoftwareAdapter(runtime, objectState, args):
    moduleHandle, ppAdapterVa = args
    if not ppAdapterVa:
        return E_POINTER
    runtime.writePointer(ppAdapterVa, 0)
    return DXGI_ERROR_UNSUPPORTED


def buildDxgiOutputDesc(runtime, profile):
    deviceName = str(profile.get("outputDeviceName", "\\\\.\\DISPLAY1"))[:31].encode("utf-16le") + b"\x00\x00"
    data = deviceName.ljust(64, b"\x00")
    data += pack("<iiiiII", int(profile.get("outputLeft", 0)), int(profile.get("outputTop", 0)), int(profile.get("outputRight", 1920)), int(profile.get("outputBottom", 1080)), 1 if profile.get("outputAttachedToDesktop", True) else 0, int(profile.get("outputRotation", 1)) & 0xFFFFFFFF)
    data += (int(profile.get("monitorHandle", 0x10001)) & runtime.ptrMax).to_bytes(runtime.ptrSize, "little")
    return data


def dxgiOutputGetDesc(runtime, objectState, args):
    descVa = args[0]
    if not descVa:
        return E_POINTER
    runtime.writeMemory(descVa, buildDxgiOutputDesc(runtime, objectState["data"]))
    return S_OK


def dxgiOutputDestroyed(runtime, objectState):
    parentVa = int(objectState["data"].get("parentVa", 0))
    if parentVa in runtime.views:
        runtime.release(runtime.getObject(parentVa), [])


def createDxgiOutput(runtime, adapterState):
    parentVa = adapterState["interfaces"][runtime.iidBytes(IID_IDXGIADAPTER)]
    profile = dict(adapterState["data"])
    profile["parentVa"] = parentVa
    outputVa = runtime.createObject(IID_IDXGIOUTPUT, data=profile, onDestroy=dxgiOutputDestroyed)
    runtime.addRef(adapterState, [])
    return outputVa

def dxgiEnumOutputs(runtime, objectState, args):
    outputIndex, ppOutputVa = args
    if not ppOutputVa:
        return E_POINTER
    runtime.writePointer(ppOutputVa, 0)
    if int(outputIndex) != 0:
        return DXGI_ERROR_NOT_FOUND
    runtime.writePointer(ppOutputVa, createDxgiOutput(runtime, objectState))
    return S_OK

def dxgiCheckInterfaceSupport(runtime, objectState, args):
    interfaceNameVa, umdVersionVa = args
    if not umdVersionVa:
        return E_POINTER
    runtime.writeMemory(umdVersionVa, bytes(8))
    return DXGI_ERROR_UNSUPPORTED


def buildDxgiAdapterDesc(runtime, profile, includeFlags):
    description = str(profile["description"])[:127].encode("utf-16le") + b"\x00\x00"
    description = description.ljust(256, b"\x00")
    data = description
    data += pack(
        "<IIII",
        int(profile["vendorId"]) & 0xFFFFFFFF,
        int(profile["deviceId"]) & 0xFFFFFFFF,
        int(profile["subSysId"]) & 0xFFFFFFFF,
        int(profile["revision"]) & 0xFFFFFFFF
    )
    memoryValues = (
        min(int(profile["dedicatedVideoMemory"]), runtime.ptrMax),
        min(int(profile["dedicatedSystemMemory"]), runtime.ptrMax),
        min(int(profile["sharedSystemMemory"]), runtime.ptrMax)
    )
    for value in memoryValues:
        data += int(value).to_bytes(runtime.ptrSize, "little")
    data += pack(
        "<II",
        int(profile["adapterLuidLow"]) & 0xFFFFFFFF,
        int(profile["adapterLuidHigh"]) & 0xFFFFFFFF
    )
    if includeFlags:
        data += pack("<I", int(profile["flags"]) & 0xFFFFFFFF)
        if runtime.arch == 64:
            data += bytes(4)
    return data


def dxgiGetDesc(runtime, objectState, args):
    descVa = args[0]
    if not descVa:
        return E_POINTER
    runtime.writeMemory(descVa, buildDxgiAdapterDesc(runtime, objectState["data"], False))
    return S_OK


def dxgiGetDesc1(runtime, objectState, args):
    descVa = args[0]
    if not descVa:
        return E_POINTER
    runtime.writeMemory(descVa, buildDxgiAdapterDesc(runtime, objectState["data"], True))
    return S_OK

def buildDxgiAdapterDesc2(runtime, profile):
    data = buildDxgiAdapterDesc(runtime, profile, False)
    data += pack("<III", int(profile.get("flags", 0)) & 0xFFFFFFFF, int(profile.get("graphicsPreemptionGranularity", 2)) & 0xFFFFFFFF, int(profile.get("computePreemptionGranularity", 2)) & 0xFFFFFFFF)
    if runtime.arch == 64:
        data += bytes(4)
    return data


def dxgiGetDesc2(runtime, objectState, args):
    descVa = args[0]
    if not descVa:
        return E_POINTER
    runtime.writeMemory(descVa, buildDxgiAdapterDesc2(runtime, objectState["data"]))
    return S_OK

def dxgiAdapterDestroyed(runtime, objectState):
    parentVa = int(objectState["data"].get("parentVa", 0))
    if parentVa in runtime.views:
        runtime.release(runtime.getObject(parentVa), [])


def createDxgiAdapter(runtime, factoryState, returnIid):
    parentVa = factoryState["interfaces"][runtime.iidBytes(IID_IDXGIFACTORY)]
    profile = dict(factoryState["data"]["profile"])
    profile["parentVa"] = parentVa
    adapterPrimaryIid = IID_IDXGIADAPTER2 if factoryState["data"]["factoryVersion"] >= 1 else IID_IDXGIADAPTER
    adapterVa = runtime.createObject(adapterPrimaryIid, data=profile, onDestroy=dxgiAdapterDestroyed)
    runtime.addRef(factoryState, [])
    adapterState = runtime.getObject(adapterVa)
    return adapterState["interfaces"][runtime.iidBytes(returnIid)]


def dxgiEnumAdapters(runtime, objectState, args):
    adapterIndex, ppAdapterVa = args
    if not ppAdapterVa:
        return E_POINTER
    runtime.writePointer(ppAdapterVa, 0)
    if int(adapterIndex) != 0:
        return DXGI_ERROR_NOT_FOUND
    runtime.writePointer(ppAdapterVa, createDxgiAdapter(runtime, objectState, IID_IDXGIADAPTER))
    return S_OK


def dxgiEnumAdapters1(runtime, objectState, args):
    adapterIndex, ppAdapterVa = args
    if not ppAdapterVa:
        return E_POINTER
    runtime.writePointer(ppAdapterVa, 0)
    if int(adapterIndex) != 0:
        return DXGI_ERROR_NOT_FOUND
    runtime.writePointer(ppAdapterVa, createDxgiAdapter(runtime, objectState, IID_IDXGIADAPTER1))
    return S_OK


def dxgiIsCurrent(runtime, objectState, args):
    return 1

def dxgiIsWindowedStereoEnabled(runtime, objectState, args):
    return 0


def dxgiCreateSwapChainForFactory2(runtime, objectState, args):
    ppSwapChainVa = int(args[-1])
    if not ppSwapChainVa:
        return E_POINTER
    runtime.writePointer(ppSwapChainVa, 0)
    return DXGI_ERROR_UNSUPPORTED


def dxgiGetSharedResourceAdapterLuid(runtime, objectState, args):
    resourceHandle, luidVa = args
    if not luidVa:
        return E_POINTER
    runtime.writeMemory(int(luidVa), bytes(8))
    if not resourceHandle:
        return DXGI_ERROR_INVALID_CALL
    profile = objectState["data"]["profile"]
    runtime.writeMemory(int(luidVa), pack("<II", int(profile["adapterLuidLow"]) & 0xFFFFFFFF, int(profile["adapterLuidHigh"]) & 0xFFFFFFFF))
    return S_OK


def dxgiRegisterStatus(runtime, objectState, args, registrationName):
    cookieVa = int(args[-1])
    if not cookieVa:
        return E_POINTER
    runtime.writeMemory(cookieVa, pack("<I", 0))
    if not int(args[0]):
        return DXGI_ERROR_INVALID_CALL
    cookie = int(objectState["data"].get("nextStatusCookie", 1)) & 0xFFFFFFFF
    if cookie == 0:
        cookie = 1
    objectState["data"]["nextStatusCookie"] = cookie + 1
    objectState["data"].setdefault(registrationName, {})[cookie] = tuple(int(value) for value in args[:-1])
    runtime.writeMemory(cookieVa, pack("<I", cookie))
    return S_OK


def dxgiRegisterStereoStatusWindow(runtime, objectState, args):
    return dxgiRegisterStatus(runtime, objectState, args, "stereoRegistrations")


def dxgiRegisterStereoStatusEvent(runtime, objectState, args):
    return dxgiRegisterStatus(runtime, objectState, args, "stereoRegistrations")


def dxgiUnregisterStereoStatus(runtime, objectState, args):
    objectState["data"].get("stereoRegistrations", {}).pop(int(args[0]) & 0xFFFFFFFF, None)
    return 0


def dxgiRegisterOcclusionStatusWindow(runtime, objectState, args):
    return dxgiRegisterStatus(runtime, objectState, args, "occlusionRegistrations")


def dxgiRegisterOcclusionStatusEvent(runtime, objectState, args):
    return dxgiRegisterStatus(runtime, objectState, args, "occlusionRegistrations")


def dxgiUnregisterOcclusionStatus(runtime, objectState, args):
    objectState["data"].get("occlusionRegistrations", {}).pop(int(args[0]) & 0xFFFFFFFF, None)
    return 0

def registerDxgiInterfaces(runtime):
    if runtime.iidBytes(IID_IDXGIOBJECT) not in runtime.interfaces:
        runtime.registerInterface(IID_IDXGIOBJECT, "IDXGIObject", (
            ComMethod("SetPrivateData", ("REFGUID", "UINT", "const void *"), ("name", "dataSize", "data"), dxgiNotImplemented),
            ComMethod("SetPrivateDataInterface", ("REFGUID", "IUnknown *"), ("name", "unknown"), dxgiNotImplemented),
            ComMethod("GetPrivateData", ("REFGUID", "UINT *", "void *"), ("name", "dataSize", "data"), dxgiGetPrivateData),
            ComMethod("GetParent", ("REFIID", "void **"), ("riid", "ppParent"), dxgiGetParent),
        ))

    if runtime.iidBytes(IID_IDXGIOUTPUT) not in runtime.interfaces:
        runtime.registerInterface(IID_IDXGIOUTPUT, "IDXGIOutput", (
            ComMethod("GetDesc", ("DXGI_OUTPUT_DESC *",), ("desc",), dxgiOutputGetDesc),
        ), baseIid=IID_IDXGIOBJECT)

    if runtime.iidBytes(IID_IDXGIADAPTER) not in runtime.interfaces:
        runtime.registerInterface(IID_IDXGIADAPTER, "IDXGIAdapter", (
            ComMethod("EnumOutputs", ("UINT", "IDXGIOutput **"), ("output", "ppOutput"), dxgiEnumOutputs),
            ComMethod("GetDesc", ("DXGI_ADAPTER_DESC *",), ("desc",), dxgiGetDesc),
            ComMethod("CheckInterfaceSupport", ("REFGUID", "LARGE_INTEGER *"), ("interfaceName", "umdVersion"), dxgiCheckInterfaceSupport),
        ), baseIid=IID_IDXGIOBJECT)

    if runtime.iidBytes(IID_IDXGIADAPTER1) not in runtime.interfaces:
        runtime.registerInterface(IID_IDXGIADAPTER1, "IDXGIAdapter1", (
            ComMethod("GetDesc1", ("DXGI_ADAPTER_DESC1 *",), ("desc",), dxgiGetDesc1),
        ), baseIid=IID_IDXGIADAPTER)

    if runtime.iidBytes(IID_IDXGIADAPTER2) not in runtime.interfaces:
        runtime.registerInterface(IID_IDXGIADAPTER2, "IDXGIAdapter2", (
            ComMethod("GetDesc2", ("DXGI_ADAPTER_DESC2 *",), ("desc",), dxgiGetDesc2),
        ), baseIid=IID_IDXGIADAPTER1)

    if runtime.iidBytes(IID_IDXGIFACTORY) not in runtime.interfaces:
        runtime.registerInterface(IID_IDXGIFACTORY, "IDXGIFactory", (
            ComMethod("EnumAdapters", ("UINT", "IDXGIAdapter **"), ("adapter", "ppAdapter"), dxgiEnumAdapters),
            ComMethod("MakeWindowAssociation", ("HWND", "UINT"), ("windowHandle", "flags"), dxgiMakeWindowAssociation),
            ComMethod("GetWindowAssociation", ("HWND *",), ("windowHandle",), dxgiGetWindowAssociation),
            ComMethod("CreateSwapChain", ("IUnknown *", "DXGI_SWAP_CHAIN_DESC *", "IDXGISwapChain **"), ("device", "desc", "ppSwapChain"), dxgiCreateSwapChain),
            ComMethod("CreateSoftwareAdapter", ("HMODULE", "IDXGIAdapter **"), ("module", "ppAdapter"), dxgiCreateSoftwareAdapter),
        ), baseIid=IID_IDXGIOBJECT)

    if runtime.iidBytes(IID_IDXGIFACTORY1) not in runtime.interfaces:
        runtime.registerInterface(IID_IDXGIFACTORY1, "IDXGIFactory1", (
            ComMethod("EnumAdapters1", ("UINT", "IDXGIAdapter1 **"), ("adapter", "ppAdapter"), dxgiEnumAdapters1),
            ComMethod("IsCurrent", (), (), dxgiIsCurrent, "BOOL"),
        ), baseIid=IID_IDXGIFACTORY)
    
    if runtime.iidBytes(IID_IDXGIFACTORY2) not in runtime.interfaces:
        runtime.registerInterface(IID_IDXGIFACTORY2, "IDXGIFactory2", (
            ComMethod("IsWindowedStereoEnabled", (), (), dxgiIsWindowedStereoEnabled, "BOOL"),
            ComMethod("CreateSwapChainForHwnd", ("IUnknown *", "HWND", "const DXGI_SWAP_CHAIN_DESC1 *", "const DXGI_SWAP_CHAIN_FULLSCREEN_DESC *", "IDXGIOutput *", "IDXGISwapChain1 **"), ("device", "windowHandle", "desc", "fullscreenDesc", "restrictToOutput", "ppSwapChain"), dxgiCreateSwapChainForFactory2),
            ComMethod("CreateSwapChainForCoreWindow", ("IUnknown *", "IUnknown *", "const DXGI_SWAP_CHAIN_DESC1 *", "IDXGIOutput *", "IDXGISwapChain1 **"), ("device", "window", "desc", "restrictToOutput", "ppSwapChain"), dxgiCreateSwapChainForFactory2),
            ComMethod("GetSharedResourceAdapterLuid", ("HANDLE", "LUID *"), ("resourceHandle", "luid"), dxgiGetSharedResourceAdapterLuid),
            ComMethod("RegisterStereoStatusWindow", ("HWND", "UINT", "DWORD *"), ("windowHandle", "message", "cookie"), dxgiRegisterStereoStatusWindow),
            ComMethod("RegisterStereoStatusEvent", ("HANDLE", "DWORD *"), ("eventHandle", "cookie"), dxgiRegisterStereoStatusEvent),
            ComMethod("UnregisterStereoStatus", ("DWORD",), ("cookie",), dxgiUnregisterStereoStatus, "VOID"),
            ComMethod("RegisterOcclusionStatusWindow", ("HWND", "UINT", "DWORD *"), ("windowHandle", "message", "cookie"), dxgiRegisterOcclusionStatusWindow),
            ComMethod("RegisterOcclusionStatusEvent", ("HANDLE", "DWORD *"), ("eventHandle", "cookie"), dxgiRegisterOcclusionStatusEvent),
            ComMethod("UnregisterOcclusionStatus", ("DWORD",), ("cookie",), dxgiUnregisterOcclusionStatus, "VOID"),
            ComMethod("CreateSwapChainForComposition", ("IUnknown *", "const DXGI_SWAP_CHAIN_DESC1 *", "IDXGIOutput *", "IDXGISwapChain1 **"), ("device", "desc", "restrictToOutput", "ppSwapChain"), dxgiCreateSwapChainForFactory2),
        ), baseIid=IID_IDXGIFACTORY1)        


def createDxgiFactory(runtime, riidVa, ppFactoryVa, profile, factoryVersion, creationFlags=0):
    try:
        registerDxgiInterfaces(runtime)
        if not ppFactoryVa:
            return E_POINTER
        runtime.writePointer(ppFactoryVa, 0)
        if not riidVa:
            return E_POINTER
        requestedIid = runtime.readMemory(riidVa, 16)
        
        allowed = {runtime.iidBytes(IID_IUNKNOWN), runtime.iidBytes(IID_IDXGIFACTORY)}
        primaryIid = IID_IDXGIFACTORY
        if int(factoryVersion) >= 1:
            allowed.add(runtime.iidBytes(IID_IDXGIFACTORY1))
            primaryIid = IID_IDXGIFACTORY1
        if int(factoryVersion) >= 2:
            allowed.add(runtime.iidBytes(IID_IDXGIFACTORY2))
            primaryIid = IID_IDXGIFACTORY2

        # print("[DXGI FACTORY] version:", int(factoryVersion))
        # print("[DXGI FACTORY] requested:", requestedIid.hex())
        # print("[DXGI FACTORY] IDXGIFactory1:", runtime.iidBytes(IID_IDXGIFACTORY1).hex())
        # print("[DXGI FACTORY] allowed:", [value.hex() for value in allowed])            
        if requestedIid not in allowed:
            return E_NOINTERFACE
        factoryVa = runtime.createObject(
            primaryIid,
            data={"factoryVersion": int(factoryVersion),"windowHandle": 0,"windowFlags": 0,"profile": dict(profile), "creationFlags": int(creationFlags) & 0xFFFFFFFF,}
        )
        factoryState = runtime.getObject(factoryVa)
        runtime.writePointer(ppFactoryVa, factoryState["interfaces"][requestedIid])
        return S_OK
    except Exception as e:
        print (e, traceback.format_exc())