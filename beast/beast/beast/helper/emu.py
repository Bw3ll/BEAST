# emu.py  (EMU class — shim additions)
from beast.beast.singleton.helpers import Singleton
from .kernelstack import KERNELSTACK
from .systemevents import SystemTimer, MessageQueue, sysEvents, ScrollManager
from ..DLLs.emu_helpers.crt import CRT

KERNEL_STACK_ADDR = 0x89000000


class EMU(metaclass=Singleton):
    def __init__(self):
        self.maxCounter = 500000  # actual max updates this from config, which supercedes this - change config.cfg if you need to change this.
        self.arch = 32
        self.debug = False
        self.breakOutOfLoops = True
        self.maxLoop =  500000 #12000
        self.useBreakLoop2 = False
        self.loopStates = {}
        self.stagnantLoopLimit = 5000
        self.useBreakOutLifetimeLimit = True
        self.breakLoopLifetimeLimit = 10000
        self.maxMultiplier = 3
        self.entryOffset = 0
        self.codeCoverage = True
        self.beginCoverage = False
        self.pid = 223 
        self.timelessDebugging = False  # todo: bramwell
        # self.winVersion = "Windows 7" # "Windows 10" ## Should make these value config. 
        # self.winSP = "SP1" # "2004"
        self.restartSeen=set()
        self.ranSigsLoad=False
        self.runSigsBefore=True
        self.ranSigsBefore=False
        self.verbose = False #replacing emulation options
        self.comRuntime = None

        self.runSigsAfter=False
        self.ranSigsAfter=False
        #self.winVersion = "Windows 10"
        #self.winSP = "2004"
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

        # Events
        self.timer     = SystemTimer()
        self.msgQueue  = MessageQueue()
        self.scroll = ScrollManager()
        self.dialogStack = []
        self.events = sysEvents
        self.seedScrollActivity()

        # Exception Trackers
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

        # Console output
        self.conout = bytes()
        self.consoleCtrlHandlers = []
        self.ctrlCDisabled = False

        self.kernelStack = KERNELSTACK(KERNEL_STACK_ADDR)
        self.errorMode = 0
        self.werFlags  = 0

        # Store C runtime globals
        self.crt = CRT(self)

        # Our beautiful DXGI profile~!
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

    # timer compatibility shims: em.X still works, em.timer.X is the real storage, can migrate later fully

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

    def continueDialog(self, uc):
        from .systemevents import continueDialog
        return continueDialog(uc, self)

    def seedScrollActivity(self):
        self.scroll.seedScrollActivity(self)


class emulationOptions(metaclass=Singleton):
    def __init__(self):
        self.verbose = False
        self.maxEmuInstr = 10000000
        self.cpuArch = 32
        self.breakLoop = True
        self.timeless_debugging_stack = False
        self.numOfIter = 30000