"""Native filtering for BEAST's dedicated primary PE write hook."""
import ctypes
import sys
from types import MethodType


class WritePython(ctypes.Structure):
    _fields_ = [(name, ctypes.c_void_p) for name in (
        'PyGILState_Ensure', 'PyGILState_Release', 'PyDict_GetItem',
        'PyObject_GetAttr', 'Py_DecRef', 'PyLong_FromUnsignedLongLong',
        'PyDict_Contains', 'PyErr_Clear', 'PyObject_Type', 'PyObject_RichCompareBool')]


class WriteHook(ctypes.Structure):
    _fields_ = [('py', WritePython)] + [
        (name, ctypes.py_object) for name in (
            'namespace', 'cpu', 'em', 'maps', 'pages', 'gran', 'noneValue',
            'trueValue', 'falseValue', 'intType', 'emName', 'mapsName', 'mixedName',
            'provenanceName', 'trackingName', 'pagesName', 'granName', 'accountName',
            'account', 'methodType', 'guardName', 'guardFunction')
    ] + [('guard', ctypes.POINTER(ctypes.c_uint64)), ('callback', ctypes.c_void_p),
         ('skipped', ctypes.c_uint64), ('forwarded', ctypes.c_uint64), ('state', ctypes.c_void_p),
         ('controller', ctypes.py_object), ('deferred', ctypes.c_uint64), ('allowDeferred', ctypes.c_uint32)]


def supportedInterpreter():
    # PyGILState_Ensure is for the main interpreter. Other runtimes keep the
    # original Unicorn callback. Free-threaded builds are outside this ABI.
    import sysconfig
    if sys.implementation.name != 'cpython' or sysconfig.get_config_var('Py_GIL_DISABLED'):
        return False
    try:
        current = ctypes.pythonapi['PyInterpreterState_Get']
        main = ctypes.pythonapi['PyInterpreterState_Main']
    except AttributeError:
        return False
    for function in (current, main):
        function.argtypes = ()
        function.restype = ctypes.c_void_p
    return current() == main()


def install(cpu, callback, wrapped, em, maps):
    from unicorn import UC_ERR_OK, UC_HOOK_MEM_READ, UC_HOOK_MEM_READ_AFTER, UC_HOOK_MEM_WRITE
    namespace = getattr(callback, '__globals__', {})
    account = getattr(maps, 'recordApiWrite', None)
    guardFunction = namespace.get('check_guard_pages')
    if (namespace.get('em') is not em or namespace.get('maps') is not maps or
            type(account) is not MethodType or account.__self__ is not maps or
            account.__func__ is not getattr(namespace.get('MemoryMap'), 'recordApiWrite', None) or
            getattr(guardFunction, '__globals__', None) is not namespace or
            em.enableProcessProvenance is not False or type(maps.hookPages) is not dict or
            type(maps.hookGran) is not int or maps.hookGran != 65536 or
            not supportedInterpreter()):
        return None
    gate = cpu.createDirectChainGate()
    library = getattr(gate, 'library', None)
    cell = em.nativeReadGuard() if hasattr(em, 'nativeReadGuard') else None
    if (cell is None or not hasattr(library, 'beastOrdinaryWrite') or
            not hasattr(library, 'beastWriteHookSize') or
            library.beastWriteHookSize() != ctypes.sizeof(WriteHook)):
        return None
    try:
        api = WritePython(*(ctypes.cast(getattr(ctypes.pythonapi, name), ctypes.c_void_p)
                            for name, _ in WritePython._fields_))
    except AttributeError:
        return None

    def forward(engine, access, address, size, value, unused):
        return wrapped(engine, access, address, size, value, em)

    relay = gate.wrapCallback(cpu, gate.memoryType)(forward)
    guard = (ctypes.c_uint64 * 2).from_buffer(cell)
    context = WriteHook(api, namespace, cpu, em, maps, maps.hookPages, maps.hookGran,
                        None, True, False, int, 'em', 'maps', 'beastMixedController',
                        'enableProcessProvenance', 'apiWriteTracking', 'hookPages',
                        'hookGran', 'recordApiWrite', account, MethodType, 'check_guard_pages',
                        guardFunction, guard, ctypes.cast(relay, ctypes.c_void_p))
    # A pre-existing data observer may have been installed before this engine
    # started wrapping observer callbacks. Keep eager publication in that case.
    context.allowDeferred = not any(kind & (UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE | UC_HOOK_MEM_READ_AFTER)
                                    for kind, _, _, _ in cpu.beastLoopObservers.values())
    context.controller = None
    handle = gate.handleType()
    status = gate.addHook(cpu._uch, ctypes.byref(handle), UC_HOOK_MEM_WRITE,
                          library.beastOrdinaryWrite, ctypes.byref(context),
                          ctypes.c_uint64(1), ctypes.c_uint64(0))
    if status != UC_ERR_OK:
        return None
    cpu._callbacks[handle.value] = (gate, relay, context, cell)
    cpu.beastOrdinaryWriteCallback = callback
    cpu.beastOrdinaryWriteHandle = handle.value
    cpu.beastOrdinaryWriteCounts = context
    return handle.value
