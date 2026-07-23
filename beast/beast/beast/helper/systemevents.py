# systemevents.py
"""
SystemEvents — virtual clock + Windows message/timer plumbing.
"""

import time as time
from dataclasses import dataclass
from collections import deque
from unicorn.x86_const import *

WINDOWS_EPOCH_OFFSET_NS = 11_644_473_600_000_000_000  # nanoseconds between 1601 and 1970
DIALOG_RETURN_ADDR_64 =  0x00DEAD0050
DIALOG_RETURN_ADDR = 0x00DEAD80
WM_INITDIALOG = 0x0110
WM_COMMAND = 0x0111
IDOK = 1
WM_TIMER = 0x0113
PM_REMOVE = 0x0001

# ════════════════════════════════════════════════════════════════════════════
# Data types
# ════════════════════════════════════════════════════════════════════════════
@dataclass 
class SystemEvents: #used to make constants visible through emu
    DIALOG_RETURN_ADDR_64: int =  DIALOG_RETURN_ADDR_64
    DIALOG_RETURN_ADDR: int = DIALOG_RETURN_ADDR
    WM_INITDIALOG: int = WM_INITDIALOG
    WM_COMMAND: int = WM_COMMAND
    IDOK: int = IDOK
    WM_TIMER: int = WM_TIMER
    PM_REMOVE: int = PM_REMOVE

sysEvents = SystemEvents()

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


# ════════════════════════════════════════════════════════════════════════════
# SystemTimer — virtual clock + timer scheduling
# ════════════════════════════════════════════════════════════════════════════

class SystemTimer:
    def __init__(self, clock_speed: int = 2_400_000_000,
                 boot_offset_ns: int = 45 * 60 * 1_000_000_000):
        self.clock_speed    = clock_speed                  # 2.4 GHz default
        self.boot_offset_ns = boot_offset_ns                # system "already up" this long at start
        self.start_time     = time.time_ns() + WINDOWS_EPOCH_OFFSET_NS - self.boot_offset_ns
        self.sleep_time     = 0
        self.programCounter = 0
        self.TIMER_RETURN_ADDR = 0x00DEAD70
        self.TIMER_RETURN_ADDR_64 = 0x00000000DEAD0070
        # SetTimer scheduling
        self.pending_timers   = {}   # timer_id -> PendingTimer
        self.timer_call_stack = []   # list[TimerCallFrame], LIFO for re-entrant firing
        self._next_timer_id   = 1

    # ── clock / time-query conversions ──────────────────────────────────────

    def currentTimeNs(self) -> int:
        """Emulated time in nanoseconds since Windows epoch (Jan 1 1601)."""
        instructions = (self.programCounter * 1_000_000_000) // self.clock_speed
        return self.start_time + self.sleep_time + instructions

    def currentDateTime(self):
        unixtime = self.currentTimeNs() - WINDOWS_EPOCH_OFFSET_NS
        return time.localtime(unixtime / 1_000_000_000)

    def currentFileTime(self) -> int:
        """100-nanosecond intervals since Jan 1 1601 - native Windows time unit."""
        return self.currentTimeNs() // 100

    def currentTimeMs(self) -> int:
        """Milliseconds since Windows epoch - for SYSTEMTIME conversions."""
        return self.currentTimeNs() // 1_000_000

    def currentTimeSinceBootNs(self) -> int:
        """Nanoseconds since system boot."""
        return self.boot_offset_ns + self.sleep_time + ((self.programCounter * 1_000_000_000) // self.clock_speed)

    def currentTimeTicks(self) -> int:
        """Milliseconds since boot - for GetTickCount/GetTickCount64."""
        elapsed_ns = self.sleep_time + ((self.programCounter * 1_000_000_000) // self.clock_speed)
        return (self.boot_offset_ns + elapsed_ns) // 1_000_000

    def currentTimeQPC(self) -> int:
        """QueryPerformanceCounter ticks since boot at 10MHz (100ns intervals)."""
        return self.currentTimeTicks() * 10000

    def currentTimeRDTSC(self) -> int:
        """Approximate TSC value in CPU cycles."""
        boot_cycles  = int(self.boot_offset_ns  * self.clock_speed / 1_000_000_000)
        sleep_cycles = int(self.sleep_time * self.clock_speed / 1_000_000_000)
        return boot_cycles + sleep_cycles + self.programCounter

    def emuSleep(self, sleepNs: int):
        """Accumulate sleep time in nanoseconds."""
        self.sleep_time += sleepNs

    # ── ms <-> instruction-count scheduling helpers ─────────────────────────

    def instructionsForMs(self, ms: int) -> int:
        """Convert a millisecond duration to an equivalent instruction-count delta."""
        return (ms * 1_000_000 * self.clock_speed) // 1_000_000_000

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


# ════════════════════════════════════════════════════════════════════════════
# MessageQueue — posted messages + WM_TIMER synthesis
# ════════════════════════════════════════════════════════════════════════════

class MessageQueue:
    def __init__(self):
        self.queue = deque()   # real posted messages — highest priority

    def post(self, hwnd: int, message: int, wparam: int, lparam: int, time_ms: int):
        self.queue.append(QueuedMessage(hwnd, message, wparam, lparam, time_ms))

    def retrieve(self, timer: SystemTimer, remove: bool):
        """
        Priority order: real posted messages first, then a synthesized
        WM_TIMER for the earliest-due timer if the queue is otherwise
        empty — matching real Windows' documented lowest-priority
        treatment of WM_TIMER (it's synthesized by GetMessage/PeekMessage,
        never actually queued).
        """
        if self.queue:
            return self.queue.popleft() if remove else self.queue[0]

        t = timer.dueTimer()
        if t is None:
            return None
        if remove:
            timer.consumeTimer(t.timer_id)
        return QueuedMessage(
            hwnd=t.hwnd, message=WM_TIMER, wparam=t.timer_id, lparam=t.proc_addr,
            time_ms=timer.currentTimeTicks(), is_timer=True, timer_id=t.timer_id,
        )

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