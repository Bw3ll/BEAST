import ctypes as C
from types import SimpleNamespace
import weakref
from unicorn.unicorn_py3.unicorn import uclib
from unicorn.x86_const import *


class LoopPython(C.Structure):
    _fields_ = [(name, C.c_void_p) for name in ('typeOf', 'decref', 'dictGet', 'dictSet', 'dictDelete', 'dictSize', 'dictNext', 'tupleSize', 'tupleGet', 'tupleNew', 'tupleSet', 'integerValue', 'integerNew', 'errorOccurred', 'clearError', 'incref')]


class LoopStep(C.Structure):
    _fields_ = [('py', LoopPython)] + [(name, C.py_object) for name in ('dictType', 'tupleType', 'integerType', 'startName', 'endName', 'totalName', 'stagnantName', 'registersName')]
    _fields_ += [('readRegisters', C.c_void_p), ('registers', C.c_int * 16)]
    _fields_ += [(name, C.c_uint32) for name in ('count', 'width', 'armed', 'pending')]
    _fields_ += [('previous', C.c_uint64 * 16), ('current', C.c_uint64 * 16)]
    _fields_ += [(name, C.c_uint64) for name in ('total', 'stagnant', 'limit', 'hard')]
    _fields_ += [(name, C.c_void_p) for name in ('states', 'key', 'state')]
    _fields_ += [(name, C.c_uint64) for name in ('arms', 'declines', 'taken', 'exits', 'snapshots', 'thresholdFallbacks', 'publishes')]
    _fields_ += [('cachedRegs', C.c_void_p)]


class NativeLoopStep:
    def __init__(self, gate, em):
        self.data = LoopStep()
        self.library = C.PyDLL(gate.library._name)
        if self.library.beastLoopStepSize() != C.sizeof(self.data):
            raise RuntimeError('Incompatible native loop structure')
        self.pointer = C.pointer(self.data)
        self.address = C.cast(self.pointer, C.c_void_p).value
        self.active = False
        self.states = self.key = None
        names = ('PyObject_Type', 'Py_DecRef', 'PyDict_GetItemWithError', 'PyDict_SetItem', 'PyDict_DelItem', 'PyDict_Size', 'PyDict_Next', 'PyTuple_Size', 'PyTuple_GetItem', 'PyTuple_New', 'PyTuple_SetItem', 'PyLong_AsUnsignedLongLong', 'PyLong_FromUnsignedLongLong', 'PyErr_Occurred', 'PyErr_Clear', 'Py_IncRef')
        for (field, unused), name in zip(LoopPython._fields_, names):
            setattr(self.data.py, field, C.cast(getattr(C.pythonapi, name), C.c_void_p).value)
        self.data.dictType, self.data.tupleType, self.data.integerType = dict, tuple, int
        self.data.startName, self.data.endName, self.data.totalName, self.data.stagnantName, self.data.registersName = 'start', 'end', 'total', 'stagnant', 'lastRegs'
        regs = (UC_X86_REG_EAX, UC_X86_REG_EBX, UC_X86_REG_ECX, UC_X86_REG_EDX, UC_X86_REG_ESI, UC_X86_REG_EDI, UC_X86_REG_ESP, UC_X86_REG_EBP) if em.arch == 32 else (UC_X86_REG_RAX, UC_X86_REG_RBX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RSI, UC_X86_REG_RDI, UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_R10, UC_X86_REG_R11, UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15, UC_X86_REG_RSP, UC_X86_REG_RBP)
        self.data.registers[:len(regs)] = regs
        self.data.count, self.data.width = len(regs), em.arch // 8
        self.data.readRegisters = C.cast(uclib.uc_reg_read_batch, C.c_void_p).value
        self.armFunction = self.library.beastArmLoopStep
        self.armFunction.argtypes = (C.POINTER(LoopStep), C.py_object, C.py_object, C.c_uint64, C.c_uint64)
        self.armFunction.restype = C.c_int
        self.publishFunction = self.library.beastPublishLoopStep
        self.publishFunction.argtypes = (C.POINTER(LoopStep),)
        self.publishFunction.restype = C.c_int
        self.library.beastClearLoopStep.argtypes = (C.POINTER(LoopStep),)
        self.library.beastClearLoopStep.restype = None
        self.finalizer = weakref.finalize(self, self.library.beastClearLoopStep, self.pointer)
        fields = ('loopStates', 'stagnantLoopLimit', 'maxLoop', 'debug', 'loopBreakHotkey', 'breakOutOfLoops')
        self.plain = type(em) is SimpleNamespace or type(em).__getattribute__ is object.__getattribute__ and all(not any(name in owner.__dict__ for owner in type(em).__mro__) for name in fields)

    def arm(self, em, key):
        if self.data.pending:
            raise RuntimeError('Unpublished native loop state')
        self.data.armed = 0
        self.active = False
        if not self.plain or em.breakOutOfLoops is not True or (em.loopBreakHotkey and not em.debug):
            return False
        limit, hard = em.stagnantLoopLimit, em.maxLoop
        if type(limit) is not int or type(hard) is not int or not 0 <= limit < 1 << 64 or not 0 <= hard < 1 << 64:
            return False
        states = em.loopStates
        status = self.armFunction(self.pointer, states, key, limit, hard)
        if status < 0:
            raise RuntimeError('Could not prepare native loop state')
        if status:
            self.states, self.key, self.active = states, key, True
        return bool(status)

    def publish(self):
        if self.active and self.data.pending and self.publishFunction(self.pointer):
            raise RuntimeError('Could not publish native loop state')
        self.data.armed = 0
        self.active = False
        self.states = self.key = None

    def counters(self):
        return {name: getattr(self.data, name) for name in ('arms', 'declines', 'taken', 'exits', 'snapshots', 'thresholdFallbacks', 'publishes')}

def createBatchStateGuard():
    import platform
    import sys
    from pathlib import Path
    if sys.implementation.name != 'cpython' or sys.version_info < (3, 9) or hasattr(sys, '_is_gil_enabled') and not sys._is_gil_enabled():
        return None
    bits = C.sizeof(C.c_void_p) * 8
    machine = platform.machine().lower()
    if sys.platform == 'win32' and machine in ('x86', 'i386', 'i686', 'amd64', 'x86_64'):
        name = 'beast_batch_win%d.dll' % bits
    elif sys.platform.startswith('linux') and bits == 64 and machine in ('amd64', 'x86_64'):
        name = 'beast_batch_linux64.so'
    else:
        return None
    names = ('pendingSuspend', 'pendingWait', 'apcPending', 'apcFrames', 'specialApcQueue', 'pendingFileRead',
             'serviceFrames', 'windowFrames', 'processExecutionPending', 'processExecutionYielded')
    values = (False, True, None, *map(sys.intern, names))
    fields = (C.py_object * len(values))(*values)
    try:
        library = C.PyDLL(str(Path(__file__).resolve().parent / 'direct_chain_native' / name))
        lookup = getattr(C.pythonapi, 'PyObject_GetOptionalAttr', None) or C.pythonapi._PyObject_LookupAttr
        functions = (C.pythonapi.PyTuple_GetItem, C.pythonapi.PyCapsule_GetPointer, C.pythonapi.PyObject_GetAttr,
                     lookup, C.pythonapi.PyObject_IsTrue, C.pythonapi.Py_DecRef, C.pythonapi.Py_IncRef)
        api = (C.c_void_p * len(functions))(*(C.cast(fn, C.c_void_p).value for fn in functions))
        method = library.beastLiveBatchMethod
        method.argtypes = (C.POINTER(C.c_void_p), C.c_uint)
        method.restype = C.c_void_p
        definition = method(api, C.sizeof(fields))
        if not definition:
            return None
        capsule = C.PYFUNCTYPE(C.py_object, C.c_void_p, C.c_void_p, C.c_void_p)(('PyCapsule_New', C.pythonapi))
        create = C.PYFUNCTYPE(C.py_object, C.c_void_p, C.py_object, C.c_void_p)(('PyCFunction_NewEx', C.pythonapi))
        return create(definition, (capsule(C.addressof(fields), None, None), fields, library), None)
    except (OSError, AttributeError):
        return None
