# emu.py  (EMU class — shim additions)
from beast.beast.singleton.helpers import Singleton
from .kernelstack import KERNELSTACK
from .systemevents import SystemTimer, MessageQueue, sysEvents, ScrollManager
from ..DLLs.emu_helpers.crt import CRT
import copy

KERNEL_STACK_ADDR = 0x89000000


class EmulationState:
    def __init__(self, clockState=None):
        self.process = None
        self.maxCounter = 500000
        self.arch = 32
        self.nativeSystemBits = 64
        self.stackGuaranteeBytes = 0
        self.guard_page_addr = None
        self.debug = False
        self.debugWinAPI = False
        self.enableCheckDivideByZero = False
        self.enableProcessProvenance = False
        self.breakOutOfLoops = True
        self.maxLoop = 500000
        self.useBreakLoop2 = False
        self.loopStates = {}
        self.promptForDialogResponses = False
        self.genericWindowHandles = True
        self.loopBreakHotkey = False
        self.loopBreakInput = {}
        self.resetLoopBreakHotkey()
        self.stagnantLoopLimit = 5000
        # self.stagnantLoopLimit = 0
        self.useBreakOutLifetimeLimit = True
        self.breakLoopLifetimeLimit = 10000
        self.maxMultiplier = 3
        self.entryOffset = 0
        self.codeCoverage = True
        self.beginCoverage = False
        self.pid = 223
        self.timelessDebugging = False
        self.restartSeen = set()
        self.ranSigsLoad = False
        self.runSigsBefore = True
        self.ranSigsBefore = False
        self.verbose = False
        self.comRuntime = None
        self.runSigsAfter = False
        self.ranSigsAfter = False
        self.timeless_debugging_stack = False
        self.restartCCInProgress = False
        self.codeCoverageStackAmt = 4000
        self.writeToTempFile = False
        self.StopExecutingAfterTraversed = True
        self.displayNonTraversedCC = True
        self.includeCallInCC = True
        self.includeJmpInCC = False
        self.excludeJmpCallCoverage = False
        self.showCCDebugInfo = False
        self.verboseCoverageLogging = False

        self.timer = SystemTimer(clockState=clockState)
        self.msgQueue = MessageQueue()
        self.scroll = ScrollManager()
        self.dialogStack = []
        self.events = sysEvents
        self.seedScrollActivity()

        self.unhandled_exception_filter = 0
        self.api_control_transferred = False
        self.esp_override = None
        self.vehHandlers = []
        self.vchHandlers = []
        self.dynamicTableAddresses = []
        self.functionTableListTail = 0xFADED000
        self.safeseh_enforce = True
        self.stack_top = 0
        self.stack_bottom = 0
        self.sehop_enforce = True
        self.stack_overflow = False
        self.unhandled_terminate = False
        self.verbose_exceptions = False
        self.handling_exception = False

        self.conout = bytes()
        self.consoleCtrlHandlers = []
        self.ctrlCDisabled = False

        self.kernelStack = KERNELSTACK(KERNEL_STACK_ADDR)
        self.errorMode = 0
        self.werFlags = 0
        self.crt = CRT(self)

        self.dxgiProfile = {
            "description": "NVIDIA GeForce RTX 3070",
            "vendorId": 0x10DE,
            "deviceId": 0x2484,
            "subSysId": 0,
            "revision": 0xA1,
            "dedicatedVideoMemory": 8 * 1024 * 1024 * 1024,
            "dedicatedSystemMemory": 0,
            "sharedSystemMemory": 8 * 1024 * 1024 * 1024,
            "adapterLuidLow": 0x1234,
            "adapterLuidHigh": 0,
            "flags": 0
        }

    def resetLoopBreakHotkey(self):
        import os
        import time

        self.loopBreakInput.clear()
        self.loopBreakInput.update({
            'nextPoll': 0.0,
            'clock': time.monotonic,
            'console': None,
            'unavailable': os.name != 'nt'
        })

    def pollLoopBreakHotkey(self):
        if not self.loopBreakHotkey:
            return False
        state = self.loopBreakInput
        if state['unavailable']:
            return False
        now = state['clock']()
        if now < state['nextPoll']:
            return False
        state['nextPoll'] = now + 1.0
        if state['console'] is None:
            try:
                state['console'] = self.openLoopBreakConsole()
            except (AttributeError, OSError):
                state['unavailable'] = True
                return False
        try:
            return self.pollLoopBreakConsole(state['console'])
        except OSError:
            state['unavailable'] = True
            return False

    def openLoopBreakConsole(self):
        import ctypes as c

        class KeyEvent(c.Structure):
            _fields_ = [('down', c.c_int32), ('repeat', c.c_uint16),
                        ('key', c.c_uint16), ('scan', c.c_uint16),
                        ('char', c.c_uint16), ('modifiers', c.c_uint32)]

        class EventData(c.Union):
            _fields_ = [('key', KeyEvent), ('padding', c.c_ubyte * 16)]

        class InputRecord(c.Structure):
            _fields_ = [('kind', c.c_uint16), ('event', EventData)]

        api = c.WinDLL('kernel32', use_last_error=True)
        api.GetStdHandle.argtypes = [c.c_uint32]
        api.GetStdHandle.restype = c.c_void_p
        api.GetConsoleMode.argtypes = [c.c_void_p, c.POINTER(c.c_uint32)]
        api.GetConsoleMode.restype = c.c_int32
        for name in ('PeekConsoleInputW', 'ReadConsoleInputW'):
            method = getattr(api, name)
            method.argtypes = [c.c_void_p, c.POINTER(InputRecord), c.c_uint32, c.POINTER(c.c_uint32)]
            method.restype = c.c_int32
        handle = api.GetStdHandle(0xfffffff6)
        mode = c.c_uint32()
        if not api.GetConsoleMode(handle, c.byref(mode)):
            raise OSError('loop hotkey requires a Windows console input handle')
        return {'ctypes': c, 'api': api, 'handle': handle,
                'record': InputRecord(), 'count': c.c_uint32(), 'held': False}

    def pollLoopBreakConsole(self, console):
        def read(consume=False):
            api = console['api']
            method = api.ReadConsoleInputW if consume else api.PeekConsoleInputW
            c = console['ctypes']
            if not method(console['handle'], c.byref(console['record']), 1, c.byref(console['count'])):
                raise OSError('cannot read console input events')
            if not console['count'].value:
                return None
            key = console['record'].event.key
            return console['record'].kind, bool(key.down), key.key, key.char, key.modifiers

        pressed = False
        for _ in range(32):
            event = read()
            if event is None:
                break
            kind, down, key, char, modifiers = event
            if kind == 1:
                isBreak = char == 2 or (key == 0x42 and modifiers & 0x0c)
                if isBreak or (key == 0x42 and console['held'] and not down):
                    read(True)
                    pressed = pressed or (down and not console['held'])
                    console['held'] = down
                elif not down or (key in (0x10, 0x11, 0x12, 0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5) and char == 0):
                    read(True)
                else:
                    break
            else:
                read(True)
        return pressed

    @property
    def programCounter(self):
        return self.timer.programCounter

    @programCounter.setter
    def programCounter(self, value):
        self.timer.programCounter = value

    @property
    def clock_speed(self):
        return self.timer.clock_speed

    @clock_speed.setter
    def clock_speed(self, value):
        self.timer.clock_speed = value

    @property
    def boot_offset_ns(self):
        return self.timer.boot_offset_ns

    @boot_offset_ns.setter
    def boot_offset_ns(self, value):
        self.timer.boot_offset_ns = value

    @property
    def start_time(self):
        return self.timer.start_time

    @start_time.setter
    def start_time(self, value):
        self.timer.start_time = value

    @property
    def sleep_time(self):
        return self.timer.sleep_time

    @sleep_time.setter
    def sleep_time(self, value):
        self.timer.sleep_time = value

    def continueTimerCallback(self, uc):
        return self.timer.continueTimerCallback(uc, self)

    def currentTimeNs(self) -> int:
        return self.timer.currentTimeNs()

    def currentDateTime(self):
        return self.timer.currentDateTime()

    def currentFileTime(self) -> int:
        return self.timer.currentFileTime()

    def currentTimeMs(self) -> int:
        return self.timer.currentTimeMs()

    def currentTimeSinceBootNs(self) -> int:
        return self.timer.currentTimeSinceBootNs()

    def currentTimeTicks(self) -> int:
        return self.timer.currentTimeTicks()

    def currentTimeQPC(self) -> int:
        return self.timer.currentTimeQPC()

    def currentTimeRDTSC(self) -> int:
        return self.timer.currentTimeRDTSC()

    def emuSleep(self, sleepNs: int):
        self.timer.emuSleep(sleepNs)
        initial = getattr(getattr(self, 'process', None), 'initialThread', None)
        if sleepNs and getattr(initial, 'schedulerSliceLimit', 0):
            self.processExecutionPending = True

    def continueDialog(self, uc):
        from .systemevents import continueDialog
        return continueDialog(uc, self)

    def seedScrollActivity(self):
        self.scroll.seedScrollActivity(self)

    def _readGuardPage(self):
        try:
            return self.__dict__['guard_page_addr']
        except KeyError:
            raise AttributeError('guard_page_addr') from None

    def _writeGuardPage(self, address):
        self.__dict__['guard_page_addr'] = address
        cell = self.__dict__.get('_nativeReadGuard')
        if cell is not None:
            cell[0] = address or 0
            cell[1] = int(address is not None)

    def _deleteGuardPage(self):
        if 'guard_page_addr' not in self.__dict__:
            raise AttributeError('guard_page_addr')
        del self.__dict__['guard_page_addr']
        cell = self.__dict__.get('_nativeReadGuard')
        if cell is not None:
            cell[1] = 0

    def nativeReadGuard(self):
        # A gate holds the array for the life of its Unicorn hook. Every CPU
        # sharing this emulation state sees guard changes immediately.
        from array import array
        if getattr(type(self), 'guard_page_addr', None) is not EmulationState.guard_page_addr:
            return None
        cell = self.__dict__.get('_nativeReadGuard')
        if cell is None:
            guard = getattr(self, 'guard_page_addr', None)
            cell = array('Q', (guard or 0, int(guard is not None)))
            self.__dict__['_nativeReadGuard'] = cell
        return cell

    guard_page_addr = property(_readGuardPage, _writeGuardPage, _deleteGuardPage)


class EMU(EmulationState, metaclass=Singleton):
    pass


class ProcessEMU(EmulationState):

    def __init__(self, settings=None):
        clockState = getattr(getattr(settings, 'timer', None), 'clockState', None)
        super().__init__(clockState)
    
        if settings is not None:
            for name in (
                'arch', 'nativeSystemBits', 'maxCounter', 'debug', 'debugWinAPI', 'breakOutOfLoops', 'maxLoop', 'enableCheckDivideByZero', 'enableProcessProvenance',                      
                'useBreakLoop2', 'stagnantLoopLimit', 'useBreakOutLifetimeLimit',
                'loopBreakHotkey', 'promptForDialogResponses',
                'genericWindowHandles',
                'breakLoopLifetimeLimit', 'maxMultiplier', 'verbose',
                'timelessDebugging', 'timeless_debugging_stack', 'winVersion',
                'winSP', 'clock_speed', 'dxgiProfile', 'apiTraceSettings',
                'userDefaultLocale', 'systemDefaultLocale', 'userDefaultUILanguage', 'installUILanguage',
                'userPreferredUILanguages', 'systemPreferredUILanguages'

            ):
                if hasattr(settings, name):
                    setattr(self, name, copy.deepcopy(getattr(settings, name)))
            if hasattr(settings, 'loopBreakInput'):
                self.loopBreakInput = settings.loopBreakInput

        self.pid = 0
        self.codeCoverage = False
        self.runSigsBefore = False
        self.runSigsAfter = False


class emulationOptions(metaclass=Singleton):
    def __init__(self):
        self.verbose = False
        self.maxEmuInstr = 10000000
        self.cpuArch = 32
        self.breakLoop = True
        self.timeless_debugging_stack = False
        self.numOfIter = 30000