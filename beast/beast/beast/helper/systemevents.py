# systemevents.py
"""
SystemEvents — virtual clock + Windows message/timer plumbing.
"""

from datetime import datetime, timedelta, timezone
from functools import lru_cache
import re
import time as time
from dataclasses import dataclass
from collections import deque
from unicorn.x86_const import *
import random

WINDOWS_EPOCH_OFFSET_NS = 11_644_473_600_000_000_000  # nanoseconds between 1601 and 1970
DIALOG_RETURN_ADDR_64 =  0x00DEAD0050
DIALOG_RETURN_ADDR = 0x00DEAD80
IDOK = 1

SB_HORZ, SB_VERT, SB_CTL = 0, 1, 2
SIF_RANGE, SIF_PAGE, SIF_POS, SIF_DISABLENOSCROLL, SIF_TRACKPOS = 0x1, 0x2, 0x4, 0x8, 0x10
SIF_ALL = SIF_RANGE | SIF_PAGE | SIF_POS | SIF_TRACKPOS

WM_MOUSEWHEEL     = 0x020A
WM_VSCROLL        = 0x0115
WM_HSCROLL        = 0x0114
WHEEL_DELTA       = 120
MOUSEEVENTF_WHEEL = 0x0800
INPUT_MOUSE       = 0
WM_INITDIALOG = 0x0110
WM_COMMAND = 0x0111
WM_TIMER = 0x0113
PM_REMOVE = 0x0001

# ════════════════════════════════════════════════════════════════════════════
# Data types
# ════════════════════════════════════════════════════════════════════════════
@dataclass
class SystemEvents:  # used to make constants visible through em.events
    DIALOG_RETURN_ADDR_64: int = DIALOG_RETURN_ADDR_64
    DIALOG_RETURN_ADDR:    int = DIALOG_RETURN_ADDR
    WM_INITDIALOG:         int = WM_INITDIALOG
    WM_COMMAND:            int = WM_COMMAND
    IDOK:                  int = IDOK
    WM_TIMER:              int = WM_TIMER
    PM_REMOVE:             int = PM_REMOVE
    SB_HORZ:               int = SB_HORZ
    SB_VERT:               int = SB_VERT
    SB_CTL:                int = SB_CTL
    SIF_RANGE:             int = SIF_RANGE
    SIF_PAGE:               int = SIF_PAGE
    SIF_POS:                int = SIF_POS
    SIF_DISABLENOSCROLL:    int = SIF_DISABLENOSCROLL
    SIF_TRACKPOS:           int = SIF_TRACKPOS
    SIF_ALL:                int = SIF_ALL
    WM_MOUSEWHEEL:          int = WM_MOUSEWHEEL
    WM_VSCROLL:             int = WM_VSCROLL
    WM_HSCROLL:             int = WM_HSCROLL
    WHEEL_DELTA:            int = WHEEL_DELTA
    MOUSEEVENTF_WHEEL:      int = MOUSEEVENTF_WHEEL
    INPUT_MOUSE:            int = INPUT_MOUSE

sysEvents = SystemEvents()


@dataclass
class ScrollBar:
    nMin:      int = 0
    nMax:      int = 100
    nPage:     int = 10
    nPos:      int = 0
    nTrackPos: int = 0



@dataclass
class DialogFrame:
    proc_addr: int
    saved_eip: int
    saved_esp: int
    hDlg:      int
    nResult:   int  = 0
    ended:     bool = False
    stage:     int  = 0   # 0 = awaiting response to WM_INITDIALOG, 1 = awaiting response to WM_COMMAND nudge

@dataclass
class PendingTimer:
    timer_id:  int
    hwnd:      int
    proc_addr: int
    elapse_ms: int
    target_time_ms: int  
    active:    bool = True


@dataclass
class TimerCallFrame:
    """Pushed when a TimerProc is invoked by DispatchMessage; popped by
    continueTimerCallback once the proc returns, to resume wherever
    DispatchMessageA was interrupted."""
    timer_id:  int
    saved_eip: int
    saved_esp: int


@dataclass
class QueuedMessage:
    hwnd:     int
    message:  int
    wparam:   int
    lparam:   int
    time_ms:  int
    is_timer: bool = False
    timer_id: int  = 0
    category: int = 0x108


# ════════════════════════════════════════════════════════════════════════════
# SystemTimer — virtual clock + timer scheduling
# ════════════════════════════════════════════════════════════════════════════
class GuestTimeZone:
    epoch = datetime(1970, 1, 1, tzinfo=timezone.utc)
    emptyDate = (0,) * 8

    @staticmethod
    @lru_cache(maxsize=32)
    def resolve(name):
        name = name.strip()
        if name.upper() in ('UTC', 'GMT', 'Z'):
            return timezone.utc
        fixed = re.fullmatch(r'(?:UTC|GMT)?([+-])(\d{2}):(\d{2})', name, re.I)
        if fixed:
            sign, hours, minutes = fixed.groups()
            if int(hours) >= 24 or int(minutes) >= 60:
                raise ValueError('Invalid guest timezone offset ' + name)
            offset = timedelta(hours=int(hours), minutes=int(minutes))
            return timezone(-offset if sign == '-' else offset)
        from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
        try:
            return ZoneInfo(name)
        except ZoneInfoNotFoundError:
            raise ValueError('Unknown guest timezone ' + name + '. Use UTC, a signed HH:MM offset, or install tzdata for IANA zones.') from None

    @classmethod
    def instant(cls, unixNs, zone=timezone.utc):
        return (cls.epoch + timedelta(microseconds=unixNs // 1000)).astimezone(zone)

    @classmethod
    @lru_cache(maxsize=64)
    def rules(cls, zone, year):
        start = datetime(year, 1, 1, tzinfo=timezone.utc)
        end = datetime(year + 1, 1, 1, tzinfo=timezone.utc)
        local = start.astimezone(zone)
        standard = daylight = local
        dates = [cls.emptyDate, cls.emptyDate]
        while not isinstance(zone, timezone) and start < end:
            step = min(start + timedelta(days=1), end)
            later = step.astimezone(zone)
            if later.utcoffset() != local.utcoffset():
                lo, hi = 0, int((step - start).total_seconds())
                while hi - lo > 1:
                    mid = (lo + hi) // 2
                    if (start + timedelta(seconds=mid)).astimezone(zone).utcoffset() == local.utcoffset():
                        lo = mid
                    else:
                        hi = mid
                wall = (start + timedelta(seconds=hi) + local.utcoffset()).replace(tzinfo=None)
                summer = bool(later.dst())
                dates[summer] = (wall.year, wall.month, (wall.weekday()+1)%7, wall.day, wall.hour, wall.minute, wall.second, 0)
                standard, daylight = (local, later) if summer else (later, local)
            start, local = step, later
        bias = -int(standard.utcoffset().total_seconds()) // 60
        change = -int((daylight.utcoffset()-standard.utcoffset()).total_seconds()) // 60
        return bias, standard.tzname(), dates[0], daylight.tzname(), dates[1], change

@dataclass
class VirtualClockState:
    clockSpeed: int
    bootOffsetNs: int
    startTimeNs: int
    sleepTimeNs: int = 0
    executedInstructions: int = 0
    systemSuspendNs: int = 0
    lastUnbiasedTick: int = 0

class SystemTimer:
    def __init__(self, clock_speed: int = 2_400_000_000,
                 boot_offset_ns: int = 45 * 60 * 1_000_000_000, clockState=None):
        self.clockState = clockState if clockState is not None else VirtualClockState(
            clock_speed, boot_offset_ns, time.time_ns() + WINDOWS_EPOCH_OFFSET_NS
        )
        self._programCounter = 0
        self.TIMER_RETURN_ADDR = 0x00DEAD70
        self.TIMER_RETURN_ADDR_64 = 0x00000000DEAD0070
        # SetTimer scheduling
        self.pending_timers   = {}   # timer_id -> PendingTimer
        self.timer_call_stack = []   # list[TimerCallFrame], LIFO for re-entrant firing
        self._next_timer_id   = 1


    # ── clock / time-query conversions ──────────────────────────────────────
    @property
    def clock_speed(self):
        return self.clockState.clockSpeed

    @clock_speed.setter
    def clock_speed(self, value):
        self.clockState.clockSpeed = value

    @property
    def boot_offset_ns(self):
        return self.clockState.bootOffsetNs

    @boot_offset_ns.setter
    def boot_offset_ns(self, value):
        self.clockState.bootOffsetNs = value

    @property
    def start_time(self):
        return self.clockState.startTimeNs

    @start_time.setter
    def start_time(self, value):
        self.clockState.startTimeNs = value
        
    def fileTimeToDosDateTime(self, value):
        from datetime import datetime, timedelta
        try:
            seconds, remainder = divmod(value, 10000000)
            seconds += int(remainder >= 10000)
            seconds += seconds & 1
            moment = datetime(1601, 1, 1) + timedelta(seconds=seconds)
        except (OverflowError, ValueError) as error:
            raise ValueError('FILETIME is outside the DOS timestamp range') from error
        if moment.year < 1980 or moment.year > 2107:
            raise ValueError('FILETIME is outside the DOS timestamp range')
        date = ((moment.year - 1980) << 9) | (moment.month << 5) | moment.day
        time = (moment.hour << 11) | (moment.minute << 5) | (moment.second // 2)
        return date, time

    @property
    def sleep_time(self):
        return self.clockState.sleepTimeNs

    @sleep_time.setter
    def sleep_time(self, value):
        self.clockState.sleepTimeNs = value

    @property
    def programCounter(self):
        return self._programCounter

    @programCounter.setter
    def programCounter(self, value):
        if value > self._programCounter:
            self.clockState.executedInstructions += value - self._programCounter
        self._programCounter = value
        
    @property
    def guestZone(self):
        return getattr(self.clockState, 'guestZone', timezone.utc)

    def guestMoment(self, local=False):
        return GuestTimeZone.instant(self.currentTimeNs() - WINDOWS_EPOCH_OFFSET_NS, self.guestZone if local else timezone.utc)

    def currentZoneBias(self):
        return -int(self.guestMoment(True).utcoffset().total_seconds())

    def fileTimeToLocalFileTime(self, value):
        biasSeconds = self.currentZoneBias()
        result = value - biasSeconds * 10000000
        if result < 0 or result > 0xFFFFFFFFFFFFFFFF:
            raise ValueError('UTC FILETIME is outside the local FILETIME range')
        return result

    def currentTimeNs(self) -> int:
        elapsed = self.sleep_time + self.clockState.executedInstructions * 1_000_000_000 // self.clock_speed
        adjustment = getattr(self.clockState, 'wallAdjustment', None)
        if adjustment is None:
            return self.start_time + elapsed
        anchorElapsed, anchorWall, rate, _ = adjustment
        return self.start_time + anchorWall + (elapsed - anchorElapsed) * rate // self.wallIncrement()
        
    def currentDateTime(self):
        return self.guestMoment(True).timetuple()

    def currentFileTime(self) -> int:
        """100-nanosecond intervals since Jan 1 1601 - native Windows time unit."""
        return self.currentTimeNs() // 100

    def currentTimeMs(self) -> int:
        elapsed = self.sleep_time + self.clockState.executedInstructions * 1_000_000_000 // self.clock_speed
        return (self.start_time + elapsed) // 1_000_000

    def currentTimeSinceBootNs(self) -> int:
        """Nanoseconds since system boot."""
        return self.boot_offset_ns + self.sleep_time + ((self.clockState.executedInstructions * 1_000_000_000) // self.clock_speed)

    def unbiasedInterruptTime(self, resolution=0):
        state = self.clockState
        ticks = (self.currentTimeSinceBootNs() - state.systemSuspendNs) // 100
        if not resolution:
            return ticks
        previous = state.lastUnbiasedTick
        value = max(previous if previous <= ticks else 0, ticks - ticks % resolution)
        state.lastUnbiasedTick = value
        return value

    def currentTimeTicks(self) -> int:
        """Milliseconds since boot - for GetTickCount/GetTickCount64."""
        elapsed_ns = self.sleep_time + ((self.clockState.executedInstructions * 1_000_000_000) // self.clock_speed)
        return (self.boot_offset_ns + elapsed_ns) // 1_000_000

    def currentTimeQPC(self) -> int:
        """QueryPerformanceCounter ticks since boot at 10MHz (100ns intervals)."""
        return self.currentTimeSinceBootNs() // 100
        

    def currentTimeRDTSC(self) -> int:
        """Approximate TSC value in CPU cycles."""
        boot_cycles  = (self.boot_offset_ns * self.clock_speed) // 1_000_000_000
        sleep_cycles = (self.sleep_time * self.clock_speed) // 1_000_000_000
        return boot_cycles + sleep_cycles + self.clockState.executedInstructions


    def emuSleep(self, sleepNs: int, systemSuspended=False):
        """Accumulate sleep time in nanoseconds."""
        self.sleep_time += sleepNs
        if systemSuspended:
            self.clockState.systemSuspendNs += sleepNs

    # ── ms <-> instruction-count scheduling helpers ─────────────────────────

    def instructionsForMs(self, ms: int) -> int:
        """Convert a millisecond duration to an equivalent instruction-count delta."""
        return (ms * 1_000_000 * self.clock_speed) // 1_000_000_000

    def instructionsUntilMs(self, deadline):
        ns = deadline * 1_000_000 - self.start_time - self.sleep_time
        target = (ns * self.clock_speed + 999_999_999) // 1_000_000_000
        return max(0, target - self.clockState.executedInstructions)

    def targetTimeMs(self, ms: int) -> int:
        """Absolute currentTimeMs() value at which `ms` ms will have elapsed."""
        return self.currentTimeMs() + ms

    def hasElapsedMs(self, target_ms: int) -> bool:
        return self.currentTimeMs() >= target_ms

    # ── SetTimer / KillTimer scheduling ─────────────────────────────────────

    def registerTimer(self, hwnd, elapse_ms, proc_addr, requested_id=0):
        timer_id = requested_id if requested_id != 0 else self._next_timer_id
        if requested_id == 0:
            self._next_timer_id += 1
        self.pending_timers[timer_id] = PendingTimer(
            timer_id=timer_id, hwnd=hwnd, proc_addr=proc_addr,
            elapse_ms=elapse_ms, target_time_ms=self.targetTimeMs(elapse_ms),
        )
        return timer_id

    def killTimer(self, timer_id: int) -> bool:
        return self.pending_timers.pop(timer_id, None) is not None

    def dueTimer(self):
        for timer_id in sorted(self.pending_timers.keys()):
            t = self.pending_timers[timer_id]
            if t.active and self.hasElapsedMs(t.target_time_ms):
                return t
        return None

    def consumeTimer(self, timer_id: int):
        t = self.pending_timers.get(timer_id)
        if t:
            t.target_time_ms = self.targetTimeMs(t.elapse_ms)

    def continueTimerCallback(self, uc, em):
        if not self.timer_call_stack:
            print("[TIMER] continueTimerCallback called with empty timer_call_stack — ignoring")
            return

        frame = self.timer_call_stack.pop()
        print("eip:",frame.saved_eip, " esp:",frame.saved_esp)
        if em.arch == 64:
            from unicorn.x86_const import UC_X86_REG_RSP, UC_X86_REG_RIP 
            uc.reg_write(UC_X86_REG_RIP, frame.saved_eip)
            uc.reg_write(UC_X86_REG_RSP, frame.saved_esp)
        else:
            from unicorn.x86_const import UC_X86_REG_ESP, UC_X86_REG_EIP 
            uc.reg_write(UC_X86_REG_EIP, frame.saved_eip)
            uc.reg_write(UC_X86_REG_ESP, frame.saved_esp)

#
    def systemTimeToFileTime(self, raw):
        import datetime
        import struct
        year, month, weekday, day, hour, minute, second, millisecond = struct.unpack('<8H', raw)
        if year < 1601 or millisecond > 999:
            raise ValueError('invalid SYSTEMTIME date')
        instant = datetime.datetime(year, month, day, hour, minute, second, millisecond * 1000)
        delta = instant - datetime.datetime(1601, 1, 1)
        value = (delta.days * 86400 + delta.seconds) * 10000000 + delta.microseconds * 10
        if value > 0xFFFFFFFFFFFFFFFF:
            raise ValueError('SYSTEMTIME is outside the FILETIME range')
        return value

    def localFileTimeToFileTime(self, value):
        biasSeconds = self.currentZoneBias()
        result = value + biasSeconds * 10000000
        if result < 0 or result > 0xFFFFFFFFFFFFFFFF:
            raise ValueError('local FILETIME is outside the UTC FILETIME range')
        return result

    def wallIncrement(self):
        return getattr(self.clockState, 'timeIncrement100ns', 156250)

    def timeAdjustment(self):
        increment = self.wallIncrement()
        state = getattr(self.clockState, 'wallAdjustment', None)
        return (state[2], increment, state[3]) if state is not None else (increment, increment, True)

    def setWallTime(self, fileTime):
        elapsed = self.currentTimeSinceBootNs() - self.boot_offset_ns
        rate, _, disabled = self.timeAdjustment()
        self.clockState.wallAdjustment = (elapsed, fileTime * 100 - self.start_time, rate, disabled)

    def untilWallTime(self, fileTime):
        rate, increment, _ = self.timeAdjustment()
        delta = max(0, fileTime - self.currentFileTime())
        return (delta * increment + rate - 1) // rate

    def setTimeAdjustment(self, rate, disabled):
        if not disabled and not rate:
            from ..DLLs.emu_helpers.handles import HandleOperationError
            raise HandleOperationError(0xc000000d, 'time adjustment must be positive', 87)
        elapsed = self.currentTimeSinceBootNs() - self.boot_offset_ns
        wall = self.currentTimeNs() - self.start_time
        self.clockState.wallAdjustment = (elapsed, wall, self.wallIncrement() if disabled else rate, bool(disabled))



# ════════════════════════════════════════════════════════════════════════════
# MessageQueue — posted messages + WM_TIMER synthesis
# ════════════════════════════════════════════════════════════════════════════

class MessageQueue:
    def __init__(self, idle_activity_chance=0.05):
        self.changedBits = 0
        self.queue = deque()   # real posted messages — highest priority
        self.idle_activity_chance = idle_activity_chance

    def post(self, hwnd: int, message: int, wparam: int, lparam: int, time_ms: int, category=0x108):
        self.enqueue(QueuedMessage(hwnd, message, wparam, lparam, time_ms, category=category))

    def enqueue(self, message):
        self.queue.append(message)
        self.changedBits |= message.category

    def timerMessage(self, clock, pending, remove, *, probe=False):
        message = QueuedMessage(
            hwnd=pending.hwnd, message=WM_TIMER,
            wparam=getattr(pending, 'publicId', pending.timer_id), lparam=pending.proc_addr,
            time_ms=clock.currentTimeTicks() & 0xFFFFFFFF, is_timer=True,
            timer_id=pending.timer_id, category=0x10,
        )
        if not probe:
            clock.consumeTimer(pending.timer_id)
            if not remove:
                self.enqueue(message)
        return message

    def retrieve(self, timer, remove: bool):
        if self.queue:
            return self.queue.popleft() if remove else self.queue[0]

        t = timer.dueTimer()
        if t is not None:
            return self.timerMessage(timer, t, remove)
        if remove and random.random() < self.idle_activity_chance:
            msg, wparam = random.choice([
                (WM_MOUSEWHEEL, (WHEEL_DELTA << 16)),
                (WM_MOUSEWHEEL, ((-WHEEL_DELTA) << 16) & 0xFFFFFFFF),
                (WM_VSCROLL, 0),
            ])
            return QueuedMessage(hwnd=0, message=msg, wparam=wparam, lparam=0,
                                  time_ms=timer.currentTimeTicks() & 0xFFFFFFFF)

        return None

# ════════════════════════════════════════════════════════════════════════════
# DialogBox — control redirection
# ════════════════════════════════════════════════════════════════════════════

def continueDialog(uc, em):
    if not em.dialogStack:
        print("[DIALOG] continueDialog called with empty dialogStack — ignoring")
        return
    frame = em.dialogStack[-1]

    if frame.ended:
        em.dialogStack.pop()
        _resume(uc, em, frame.saved_eip, frame.saved_esp, frame.nResult)
        print(f"[DIALOG] ended via EndDialog — nResult={frame.nResult}")
        return

    if frame.stage == 0:
        frame.stage = 1
        print("[DIALOG] no EndDialog after WM_INITDIALOG — sending WM_COMMAND/IDOK nudge")
        _invoke(uc, em, frame.proc_addr, frame.hDlg, WM_COMMAND, IDOK, 0)
        return

    em.dialogStack.pop()
    print("[DIALOG] no EndDialog after nudge — defaulting nResult=IDOK")
    _resume(uc, em, frame.saved_eip, frame.saved_esp, IDOK)


def _invoke(uc, em, proc_addr, hDlg, msg, wparam, lparam):
    ret_addr = sysEvents.DIALOG_RETURN_ADDR_64 if em.arch == 64 else sysEvents.DIALOG_RETURN_ADDR
    if em.arch == 64:
        rsp = uc.reg_read(UC_X86_REG_RSP) - 40
        uc.mem_write(rsp, ret_addr.to_bytes(8, 'little'))
        uc.reg_write(UC_X86_REG_RSP, rsp)
        uc.reg_write(UC_X86_REG_RCX, hDlg)
        uc.reg_write(UC_X86_REG_RDX, msg)
        uc.reg_write(UC_X86_REG_R8,  wparam)
        uc.reg_write(UC_X86_REG_R9,  lparam)
        uc.reg_write(UC_X86_REG_RIP, proc_addr)
    else:
        esp = uc.reg_read(UC_X86_REG_ESP)
        for val in (lparam, wparam, msg, hDlg, ret_addr):
            esp -= 4
            uc.mem_write(esp, val.to_bytes(4, 'little'))
        uc.reg_write(UC_X86_REG_ESP, esp)
        uc.reg_write(UC_X86_REG_EIP, proc_addr)


def _resume(uc, em, eip, esp, retval):
    if em.arch == 64:
        uc.reg_write(UC_X86_REG_RIP, eip)
        uc.reg_write(UC_X86_REG_RSP, esp)
        uc.reg_write(UC_X86_REG_RAX, retval)
    else:
        uc.reg_write(UC_X86_REG_EIP, eip)
        uc.reg_write(UC_X86_REG_ESP, esp)
        uc.reg_write(UC_X86_REG_EAX, retval)

class ScrollManager:
    def __init__(self):
        self.bars = {}

    def get(self, hwnd, nBar):
        key = (hwnd, nBar)
        if key not in self.bars:
            self.bars[key] = ScrollBar()
        return self.bars[key]

    def seedScrollActivity(self, em):
        now = em.timer.currentTimeTicks() & 0xFFFFFFFF
        em.msgQueue.post(0, sysEvents.WM_MOUSEWHEEL, (sysEvents.WHEEL_DELTA << 16), 0, now, category=0x4)
        em.msgQueue.post(0, sysEvents.WM_VSCROLL, 0, 0, now)
        em.msgQueue.post(0, sysEvents.WM_MOUSEWHEEL, ((-sysEvents.WHEEL_DELTA) << 16) & 0xFFFFFFFF, 0, now, category=0x4)


class TimingPollPlan:
    clockNames = frozenset(('GetTickCount', 'GetTickCount64', 'NtGetTickCount', 'ZwGetTickCount'))

    @staticmethod
    def decode(raw, start, decodeInstruction):
        instructions = []
        offset = 0
        while offset < len(raw) and len(instructions) < 128:
            address, size, mnemonic, operands = decodeInstruction(raw[offset:offset + 15], start + offset)
            if not 0 < size <= len(raw) - offset or mnemonic not in ('nop', 'mov', 'sub', 'cmp', 'test', 'call', 'jb', 'jbe', 'ja', 'jae', 'je', 'jne', 'jmp'):
                return None
            instructions.append((address, size, mnemonic, tuple(part.strip() for part in operands.split(',')) if operands else ()))
            offset += size
        if offset != len(raw) or len(instructions) < 2:
            return None
        return tuple(instructions)

    def __init__(self, uc, em, thread, start, end, raw, instructions, api):
        self.uc = uc
        self.em = em
        self.thread = thread
        self.start = start
        self.end = end
        self.raw = raw
        self.instructions = instructions
        self.registers = {}
        self.memory = {}
        self.inputs = {}
        self.writes = set()
        self.readMemory = {}
        self.writeMemory = set()
        self.stack = int(uc.reg_read(UC_X86_REG_RSP if em.arch == 64 else UC_X86_REG_ESP))
        self.api = api
        self.callAddress = None
        self.callIndex = None
        self.comparison = None
        self.inclusive = False
        self.width = 64 if api['name'] == 'GetTickCount64' and em.arch == 64 else 32
        if api['name'] == 'GetTickCount64' and em.arch != 64:
            raise ValueError('split tick result')
        terminal = instructions[-1]
        if len(terminal[3]) != 1 or int(terminal[3][0], 0) != start or terminal[0] != end:
            raise ValueError('back edge')
        if terminal[2] in ('jb', 'jbe', 'je'):
            predicate = terminal
            self.inclusive = terminal[2] in ('jbe', 'je')
        elif terminal[2] == 'jmp' and len(instructions) >= 3:
            predicate = instructions[-2]
            if predicate[2] not in ('jae', 'ja', 'jne') or len(predicate[3]) != 1 or int(predicate[3][0], 0) <= end:
                raise ValueError('exit edge')
            self.inclusive = predicate[2] in ('ja', 'jne')
        else:
            raise ValueError('unsigned elapsed predicate')
        zeroOnly = predicate[2] in ('je', 'jne')
        subtraction = None
        previous = None
        for index, instruction in enumerate(instructions):
            address, size, mnemonic, operands = instruction
            if instruction is predicate:
                if previous == 'sub':
                    if not zeroOnly or self.comparison is not None:
                        raise ValueError('subtraction flags')
                    self.comparison = subtraction
                if previous not in ('cmp', 'test', 'sub') or self.comparison is None:
                    raise ValueError('comparison flags')
            elif instruction is terminal:
                pass
            elif mnemonic == 'nop' and not operands:
                pass
            elif mnemonic == 'call':
                if self.callAddress is not None or address != api['address'] or len(operands) != 1:
                    raise ValueError('extra or unmodeled call')
                target = self.readOperand(instruction, operands[0], callTarget=True)
                if target[0] != 'constant' or target[2] != api['target']:
                    raise ValueError('clock call target')
                self.callAddress = address
                self.callIndex = index
                volatile = ('rax', 'rcx', 'rdx', 'r8', 'r9', 'r10', 'r11') if em.arch == 64 else ('eax', 'ecx', 'edx')
                for register in volatile:
                    self.registers[register] = None
                    self.writes.add(register)
                self.registers['rax' if em.arch == 64 else 'eax'] = ('clock', self.width, 0)
            elif mnemonic == 'mov' and len(operands) == 2:
                self.writeOperand(instruction, operands[0], self.readOperand(instruction, operands[1]))
            elif mnemonic == 'sub' and len(operands) == 2:
                left = self.readOperand(instruction, operands[0])
                right = self.readOperand(instruction, operands[1])
                if left[0] != 'clock' or right[0] != 'constant' or left[1] != self.width:
                    raise ValueError('non-clock arithmetic')
                subtraction = (right[2] & ((1 << self.width) - 1), 0)
                self.writeOperand(instruction, operands[0], ('elapsed', self.width, subtraction[0]))
            elif mnemonic in ('cmp', 'test') and len(operands) == 2:
                if self.comparison is not None:
                    raise ValueError('extra comparison')
                left = self.readOperand(instruction, operands[0])
                right = self.readOperand(instruction, operands[1])
                if mnemonic == 'test' and left[0] == 'elapsed' and left[1] == self.width and right == left:
                    self.comparison = (left[2], 0)
                elif mnemonic == 'cmp' and left[0] == 'elapsed' and left[1] == self.width and right[0] == 'constant':
                    self.comparison = (left[2], right[2] & ((1 << self.width) - 1))
                elif mnemonic == 'cmp' and zeroOnly and left[0] == 'clock' and left[1] == self.width and right[0] == 'constant':
                    self.comparison = (right[2] & ((1 << self.width) - 1), 0)
                elif mnemonic == 'cmp' and zeroOnly and right[0] == 'clock' and right[1] == self.width and left[0] == 'constant':
                    self.comparison = (left[2] & ((1 << self.width) - 1), 0)
                else:
                    raise ValueError('non-clock comparison')
            else:
                raise ValueError('unsupported loop instruction')
            if mnemonic not in ('mov', 'nop'):
                previous = mnemonic
        if self.callAddress is None or self.comparison is None or set(self.inputs) & self.writes:
            raise ValueError('loop-carried register dependency')
        for address, width in self.writeMemory:
            if any(address < other + count and other < address + width for other, count in self.readMemory):
                raise ValueError('loop-carried memory dependency')
        self.baseline, self.limit = self.comparison
        if zeroOnly and self.limit != 0:
            raise ValueError('nonzero equality timeout')
        self.goal = self.limit + int(self.inclusive)
        if not 0 < self.goal <= 0x7FFFFFFF:
            raise ValueError('ambiguous or unbounded timeout')
        self.signature = (start, end, raw, api['name'], api['target'], self.width, self.baseline, self.goal, self.stack, tuple(sorted(self.inputs.items())), tuple(sorted(self.readMemory.items())))
    def registerRoot(self, name):
        if name in ('eax', 'ebx', 'ecx', 'edx', 'esi', 'edi', 'ebp', 'esp'):
            return 'r' + name[1:] if self.em.arch == 64 else name
        if self.em.arch == 64 and name in ('rax', 'rbx', 'rcx', 'rdx', 'rsi', 'rdi', 'rbp', 'rsp', 'r8', 'r9', 'r10', 'r11', 'r12', 'r13', 'r14', 'r15'):
            return name
        if self.em.arch == 64 and name in ('r8d', 'r9d', 'r10d', 'r11d', 'r12d', 'r13d', 'r14d', 'r15d'):
            return name[:-1]
        raise ValueError('partial or special register')

    def readRegister(self, name, width):
        root = self.registerRoot(name)
        if root in self.registers:
            value = self.registers[root]
            if value is None:
                raise ValueError('volatile register dependency')
            if value[0] != 'constant' and width < value[1]:
                raise ValueError('truncated clock value')
            return value if value[0] != 'constant' else ('constant', width, value[2] & ((1 << width) - 1))
        value = int(self.uc.reg_read(globals()['UC_X86_REG_' + root.upper()]))
        self.inputs[root] = value
        return ('constant', width, value & ((1 << width) - 1))

    def operand(self, text):
        import re

        if re.fullmatch(r'-?(?:0x[0-9a-f]+|[0-9]+)', text):
            return 'immediate', self.em.arch, int(text, 0)
        if 'ptr' not in text:
            self.registerRoot(text)
            return 'register', 64 if text.startswith('r') and not text.endswith('d') else 32, text
        match = re.fullmatch(r'(dword|qword) ptr \[([a-z][a-z0-9]*|0x[0-9a-f]+)(?: ([+-]) (0x[0-9a-f]+|[0-9]+))?\]', text)
        if match is None:
            raise ValueError('unsupported memory operand')
        kind, base, sign, amount = match.groups()
        displacement = int(amount, 0) * (-1 if sign == '-' else 1) if amount else 0
        if base.startswith('0x'):
            displacement += int(base, 0)
            base = ''
        return 'memory', 64 if kind == 'qword' else 32, (base, displacement)

    def memoryAddress(self, instruction, operand, callTarget=False):
        kind, width, (base, displacement) = operand
        if callTarget and base in ('rip', 'eip'):
            return instruction[0] + instruction[1] + displacement
        if callTarget and not base:
            return displacement & ((1 << self.em.arch) - 1)
        if base not in ('rsp', 'rbp', 'esp', 'ebp'):
            raise ValueError('non-stack data')
        address = self.readRegister(base, self.em.arch)[2] + displacement
        if not self.stack <= address or address + width // 8 > self.thread.stackBase or address < self.thread.stackLimit:
            raise ValueError('outside active stack')
        if self.em.arch == 64 and address < self.stack + 32:
            raise ValueError('callee shadow space')
        return address

    def readOperand(self, instruction, text, callTarget=False):
        operand = self.operand(text)
        kind, width, value = operand
        if kind == 'immediate':
            return ('constant', width, value & ((1 << width) - 1))
        if kind == 'register':
            return self.readRegister(value, width)
        address = self.memoryAddress(instruction, operand, callTarget)
        key = (address, width // 8)
        if key in self.memory:
            return self.memory[key]
        if any(address < other + count and other < address + width // 8 for other, count in self.writeMemory):
            raise ValueError('overlapping spill')
        data = bytes(self.uc.mem_read(address, width // 8))
        self.readMemory[key] = data
        return ('constant', width, int.from_bytes(data, 'little'))

    def writeOperand(self, instruction, text, value):
        operand = self.operand(text)
        kind, width, name = operand
        if value[0] != 'constant' and width < value[1]:
            raise ValueError('output width')
        if value[0] == 'constant':
            value = ('constant', width, value[2] & ((1 << width) - 1))
        if kind == 'register':
            name = self.registerRoot(name)
            if name in ('rsp', 'rbp', 'esp', 'ebp'):
                raise ValueError('stack adjustment')
            self.registers[name] = value
            self.writes.add(name)
        elif kind == 'memory':
            address = self.memoryAddress(instruction, operand)
            key = (address, width // 8)
            if any(address < other + count and other < address + width // 8 and key != (other, count) for other, count in self.writeMemory):
                raise ValueError('overlapping spill')
            self.memory[key] = value
            self.writeMemory.add(key)
        else:
            raise ValueError('output operand')

    def unchanged(self, uc, context=None):
        registers = context if context is not None else uc
        if int(registers.reg_read(UC_X86_REG_RIP if self.em.arch == 64 else UC_X86_REG_EIP)) != self.start:
            return False
        if bytes(uc.mem_read(self.start, len(self.raw))) != self.raw:
            return False
        if int(registers.reg_read(UC_X86_REG_RSP if self.em.arch == 64 else UC_X86_REG_ESP)) != self.stack:
            return False
        if any(int(registers.reg_read(globals()['UC_X86_REG_' + name.upper()])) != value for name, value in self.inputs.items()):
            return False
        return all(bytes(uc.mem_read(address, width)) == value for (address, width), value in self.readMemory.items())

    def remainingNs(self):
        elapsed = (int(self.em.currentTimeTicks()) - self.baseline) & ((1 << self.width) - 1)
        if elapsed >= self.goal:
            return 0
        return (self.goal - elapsed) * 1000000 - int(self.em.currentTimeSinceBootNs()) % 1000000
