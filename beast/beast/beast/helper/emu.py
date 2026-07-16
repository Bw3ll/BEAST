from beast.beast.singleton.helpers import Singleton
WINDOWS_EPOCH_OFFSET_NS = 11_644_473_600_000_000_000  # nanoseconds between 1601 and 1970
import time as time
from .kernelstack import KERNELSTACK

KERNEL_STACK_ADDR = 0x89000000

class EMU(metaclass=Singleton):
    def __init__(self):
        self.maxCounter = 500000
        self.arch = 32
        self.debug = False
        self.breakOutOfLoops = True
        self.maxLoop = 12000  # to break out of loops
        self.useBreakOutLifetimeLimit = True
        self.breakLoopLifetimeLimit = 10000   ## if we go this many past the last time we had a breakout, we reset lifetime breakout
        self.maxMultiplier =3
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

        #Time Trackers
        self.programCounter = 0
        self.clock_speed = 2_400_000_000          # 2.4 GHz
        self.boot_offset_ns = 45 * 60 * 1_000_000_000  # system appears to have been up 45 mins before emulation started
        self.start_time     = time.time_ns() + WINDOWS_EPOCH_OFFSET_NS - self.boot_offset_ns
        self.sleep_time     = 0

        #Exception Trackers
        self.unhandled_exception_filter = 0
        self.api_control_transferred = False
        self.esp_override = None
        self.vehHandlers = []
        self.vchHandlers = []
        self.safeseh_enforce = True
        self.stack_top = 0
        self.stack_bottom = 0
        self.sehop_enforce = True
        self.stack_overflow = False
        self.unhandled_terminate = False
        self.verbose_exceptions = False
        self.handling_exception = False # Debug only

        # Console output
        self.conout = bytes()

        self.kernelStack = KERNELSTACK(KERNEL_STACK_ADDR)



    def currentTimeNs(self) -> int:
        """Emulated time in nanoseconds since Windows epoch (Jan 1 1601)."""
        instructions = (self.programCounter * 1_000_000_000) // self.clock_speed
        print("Calculating current time... \nStart: ",self.start_time,"\nSleep:",self.sleep_time,"\nInstructions:",instructions)
        print("Current program counter value:", self.programCounter)
        return self.start_time + self.sleep_time + instructions

    def currentDateTime(self):
        unixtime = self.currentTimeNs() - WINDOWS_EPOCH_OFFSET_NS
        return time.localtime(unixtime/1_000_000_000)

    def currentFileTime(self) -> int:
        """100-nanosecond intervals since Jan 1 1601 - native Windows time unit."""
        return self.currentTimeNs() // 100

    def currentTimeMs(self) -> int:
        """Milliseconds since Windows epoch - for SYSTEMTIME conversions."""
        return self.currentTimeNs() // 1_000_000

    def currentTimeSinceBootNs(self) -> int:
        """Returns the number of nanoseconds since system boot"""
        return self.boot_offset_ns + self.sleep_time + ((self.programCounter * 1_000_000_000) // self.clock_speed)

    def currentTimeTicks(self) -> int:
        """Milliseconds since boot - for GetTickCount/GetTickCount64."""
        elapsed_ns = self.sleep_time + ((self.programCounter * 1_000_000_000) // self.clock_speed)
        return (self.boot_offset_ns + elapsed_ns) // 1_000_000

    def currentTimeQPC(self) -> int:
        """
        QueryPerformanceCounter ticks since boot at 10MHz (100ns intervals).
        Mirrors GetTickCount but at higher resolution - uptime based, not epoch based.
        """
        return self.currentTimeTicks() * 10000  # ms to 100ns intervals (10 ticks per ms)

    def currentTimeRDTSC(self) -> int:
        """Approximate TSC value in CPU cycles."""
        boot_cycles  = int(self.boot_offset_ns  * self.clock_speed / 1_000_000_000)
        sleep_cycles = int(self.sleep_time * self.clock_speed / 1_000_000_000)
        return boot_cycles + sleep_cycles + self.programCounter

    def emuSleep(self, sleepNs: int):
        """Accumulate sleep time in nanoseconds."""
        self.sleep_time += sleepNs
        

class emulationOptions(metaclass=Singleton):
    def __init__(self):
        self.verbose = False
        self.maxEmuInstr = 10000000
        self.cpuArch = 32
        self.breakLoop = True
        self.timeless_debugging_stack = False
        self.numOfIter = 30000
