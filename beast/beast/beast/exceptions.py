import ctypes as C
import traceback
from unicorn import Uc, UcError
from unicorn.x86_const import (
    UC_X86_REG_EIP, UC_X86_REG_EBP, UC_X86_REG_ESP, UC_X86_REG_EBX,
    UC_X86_REG_EAX, UC_X86_REG_ECX, UC_X86_REG_EFLAGS,
    UC_X86_REG_RIP, UC_X86_REG_RBP, UC_X86_REG_RSP,
    UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX,
    UC_X86_REG_R8,  UC_X86_REG_R9,
)
from beast.beast.DLLs.emu_helpers.structures import (
    EXCEPTION_RECORD, EXCEPTION_REGISTRATION, EXCEPTION_POINTERS, CONTEXT,
    writeExceptionRecord, readExceptionRecord,
    writeExceptionRegistration, readExceptionRegistration,
    writeExceptionPointers, readExceptionPointers,
    writeContext, readContext,
    snapshotContext, restoreContext,
    getSEHChainHead, setSEHChainHead, dumpSEHChain, SCOPETABLE_ENTRY, readScopeEntry,
    SIZEOF_EXCEPTION_RECORD32, SIZEOF_EXCEPTION_RECORD64,
    SIZEOF_CONTEXT32,          SIZEOF_CONTEXT64,
    SIZEOF_EXCEPTION_POINTERS32, SIZEOF_EXCEPTION_POINTERS64,
)
import struct
from .DLLs.emu_helpers.handles import HandlesDict
from dataclasses import dataclass, field
from typing import Optional, Callable, Any

# ── EXCEPTION_DISPOSITION values (frame-based handlers) ──────────────────────
DISP_CONTINUE_EXECUTION = 0
DISP_CONTINUE_SEARCH    = 1
DISP_NESTED_EXCEPTION   = 2
DISP_COLLIDED_UNWIND    = 3

# ── Filter return values ──────────────────────────────────────────────────────
FILTER_CONTINUE_EXECUTION = 0xFFFFFFFF
FILTER_CONTINUE_SEARCH    = 0x00000000
FILTER_EXECUTE_HANDLER    = 0x00000001

# ── Sentinel / magic addresses ────────────────────────────────────────────────
SEH_CHAIN_END_32              = 0xFFFFFFFF
SEH_RETURN_ADDR               = 0x00DEAD00
UNWIND_RETURN_ADDR            = 0x00DEAD10
VEH_RETURN_ADDR               = 0x00DEAD20
VCH_RETURN_ADDR               = 0x00DEAD30
SEHOP_SENTINEL_DEFAULT        = 0x00DEAD40
SEH_DISPATCHER_MARKER_HANDLER = 0x00DEAD50
SEH_DISPATCHER_MARKER_FRAME   = 0x00DEAD60

# x64 sentinels live above 4 GB so they never alias x86 sentinels
SEH_RETURN_ADDR_64    = 0x00000000DEAD0000
UNWIND_RETURN_ADDR_64 = 0x00000000DEAD0010
VEH_RETURN_ADDR_64    = 0x00000000DEAD0020
VCH_RETURN_ADDR_64    = 0x00000000DEAD0030

# ── Status codes ──────────────────────────────────────────────────────────────
STATUS_GUARD_PAGE_VIOLATION     = 0x80000001
STATUS_DATATYPE_MISALIGNMENT    = 0x80000002
STATUS_BREAKPOINT               = 0x80000003
STATUS_SINGLE_STEP              = 0x80000004
STATUS_NONCONTINUABLE_EXCEPTION = 0xC0000025
STATUS_ACCESS_VIOLATION         = 0xC0000005
STATUS_INVALID_HANDLE           = 0xC0000008
STATUS_ILLEGAL_INSTRUCTION      = 0xC000001D
STATUS_PRIVILEGED_INSTRUCTION   = 0xC0000096
STATUS_ARRAY_BOUNDS_EXCEEDED    = 0xC000008C
STATUS_FLOAT_DIVIDE_BY_ZERO     = 0xC000008E
STATUS_FLOAT_INVALID_OPERATION  = 0xC0000090
STATUS_INTEGER_DIVIDE_BY_ZERO   = 0xC0000094
STATUS_FLOAT_INEXACT_RESULT     = 0xC000008F
STATUS_FLOAT_OVERFLOW           = 0xC0000091
STATUS_INTEGER_OVERFLOW         = 0xC0000095
STATUS_FLOAT_UNDERFLOW          = 0xC0000093
STATUS_STACK_OVERFLOW           = 0xC00000FD

EXCEPTION_UNWINDING   = 0x2
EH3_TOPMOST_TRY_LEVEL = 0xFFFFFFFF   # -1
EH4_TOPMOST_TRY_LEVEL = 0xFFFFFFFE   # -2
EH4_NO_GS_COOKIE      = 0xFFFFFFFE   # -2

global EH3_VA
global EH4_VA
global cached_security_cookie
global eh4cookieaddr
EH3_VA = None
EH4_VA = None
cached_security_cookie = None
eh4cookieaddr = None


# ── ExceptionDispatch dataclass ───────────────────────────────────────────────
@dataclass
class ExceptionDispatch:
    # identity (constant for this whole event)
    except_code:  int = 0
    except_flags: int = 0
    except_addr:  int = 0
    exc_info:     Optional[list] = None
    prev_pc:      int = 0

    # the package (built once, flows VEH → SEH → VCH)
    p_record:  int = 0
    p_context: int = 0
    p_ptrs:    int = 0
    saved_esp: int = 0          # RSP on x64, ESP on x86

    # per-phase state
    run_VEH:   set = field(default_factory=set)
    run_VCH:   set = field(default_factory=set)
    veh_index: int = 0
    vch_index: int = 0

    # SEH states (x86 chain walk)
    frame:               int  = 0
    in_unhandled_filter: bool = False

    # EH3/EH4 states (x86 only)
    scope_ptr:       int  = 0
    scope_header:    int  = 0
    saved_ebp:       int  = 0
    try_level:       int  = 0
    entry_try_level: int  = 0
    in_filter:       bool = False
    is_eh4:          bool = False

    # x64 SEH states
    establisher_frame: int = 0   # RSP value after function prologue
    scope_index64:     int = 0   # current index into flat C-specific-handler scope table

    # unwind states
    queue:        list             = field(default_factory=list)
    ret_eax:      int              = 0
    real_ret:     int              = 0
    real_esp:     int              = 0
    continuation: Optional[Callable] = None
    in_finally:   bool             = False

    # internal redirect
    redirect_eip: int = 0

    # dispatcher marker (x86 NT shadow for generic handler calls)
    dispatcher_marker_active:    bool = False
    dispatcher_marker_saved_fs0: int  = 0


exceptionStack = []

class WindowsException(UcError):
    def __init__(self, code, address=0, info=None):
        super().__init__(code)
        self.fault_address = address
        self.exception_information = info


# ════════════════════════════════════════════════════════════════════════════
# VEH  –  arch-agnostic (same handler list on x86 and x64)
# ════════════════════════════════════════════════════════════════════════════

def dispatchVEH(uc, em, except_code: int, except_flags: int = 0,
                except_address: int = 0,
                exception_information: list = None,
                resume_eip: int = None,
                parent_record: int = 0):

    handlers = em.vehHandlers
    is64 = (em.arch == 64)

    print(f"[VEH] dispatchVEH called")
    print(f"[VEH]   except_code    = 0x{except_code:08X}")
    print(f"[VEH]   except_flags   = 0x{except_flags:08X}")
    print(f"[VEH]   except_address = 0x{except_address:016X}" if is64
          else f"[VEH]   except_address = 0x{except_address:08X}")
    print(f"[VEH]   handler count  = {len(handlers)}")

    # arch-aware live stack pointer log
    if is64:
        live_rsp = uc.reg_read(UC_X86_REG_RSP)
        print(f"[VEH]   RSP = 0x{live_rsp:016X}")
    else:
        ebp = uc.reg_read(UC_X86_REG_EBP)
        ebp_minus_18 = (ebp - 0x18) & 0xFFFFFFFF
        try:
            stored_esp = int.from_bytes(bytes(uc.mem_read(ebp_minus_18, 4)), 'little')
        except Exception:
            stored_esp = 0
        print(f"[VEH]   ESP = 0x{stored_esp:08X}")

    for i, hv in enumerate(handlers):
        h = HandlesDict.get(hv)
        if h is None:
            continue
        h.data["refCount"] += 1
        fn = h.data["handlerFunc"]
        print(f"[VEH]   handler[{i}] = handle=0x{hv:08X}  func=0x{fn:08X}")

    record_ptr = 0
    if exceptionStack:
        record_ptr = exceptionStack[-1].p_record
        except_flags |= 0x10
    if parent_record != 0:
        record_ptr = parent_record
        except_flags |= 0x10

    try:
        context = snapshotContext(uc, em.arch)

        # apply esp/rsp override if set
        if em.esp_override:
            if is64:
                context.Rsp = em.esp_override
            else:
                context.Esp = em.esp_override
            em.esp_override = None

        # bake resume address into the saved context
        if resume_eip is not None:
            if is64:
                context.Rip = resume_eip
            else:
                context.Eip = resume_eip

        if is64:
            print(f"[VEH]   context snapshot: RIP=0x{context.Rip:016X}  RSP=0x{context.Rsp:016X}")
        else:
            print(f"[VEH]   context snapshot: EIP=0x{context.Eip:08X}  ESP=0x{context.Esp:08X}")

        # second pass esp_override (belt-and-suspenders)
        resume_esp = getattr(em, 'esp_override', None)
        if resume_esp is not None:
            em.esp_override = None
            if is64:
                context.Rsp = resume_esp
            else:
                context.Esp = resume_esp

        # allocate the exception package with arch-correct sizes
        rec_size = SIZEOF_EXCEPTION_RECORD64 if is64 else SIZEOF_EXCEPTION_RECORD32
        ctx_size = SIZEOF_CONTEXT64          if is64 else SIZEOF_CONTEXT32
        ptr_size = SIZEOF_EXCEPTION_POINTERS64 if is64 else SIZEOF_EXCEPTION_POINTERS32

        p_record  = exceptionAlloc(uc, rec_size)
        p_context = exceptionAlloc(uc, ctx_size)
        p_ptrs    = exceptionAlloc(uc, ptr_size)

        print(f"[VEH]   alloc: p_record=0x{p_record:08X}  p_context=0x{p_context:08X}  p_ptrs=0x{p_ptrs:08X}")

        if not all([p_record, p_context, p_ptrs]):
            print("[VEH]   ERROR: allocation failed — aborting VEH dispatch")
            return False

        writeExceptionRecord(uc, p_record, em.arch,
                             exception_code        = except_code,
                             exception_flags       = except_flags,
                             exception_address     = except_address,
                             exception_record_ptr  = record_ptr,
                             number_parameters     = len(exception_information)
                                                     if exception_information else 0,
                             exception_information = exception_information)
        uc.mem_write(p_context, bytes(context))
        writeExceptionPointers(uc, p_ptrs, em.arch, p_record, p_context)

        saved_sp = context.Rsp if is64 else context.Esp

        currentDispatch = ExceptionDispatch(
            except_code  = except_code,
            except_flags = except_flags,
            except_addr  = except_address,
            exc_info     = exception_information,
            prev_pc      = except_address,
            p_record     = p_record,
            p_context    = p_context,
            p_ptrs       = p_ptrs,
            saved_esp    = saved_sp,
        )
        exceptionStack.append(currentDispatch)

        if not handlers:
            print("[VEH]   no VEH handlers — falling through to SEH")
            return dispatchSEH(uc, em)

        print(f"[VEH]   state stored — calling vehCallNext (index=0)")
        vehCallNext(uc, em)
        return True

    except Exception as e:
        print(f"[VEH]   dispatchVEH EXCEPTION: {e}")
        print(traceback.format_exc())
        return False


def vehCallNext(uc, em):
    handlers = em.vehHandlers
    info     = exceptionStack[-1]
    is64     = (em.arch == 64)

    if info.veh_index >= len(handlers):
        print("[VEH]   exhausted all VEH handlers — falling through to SEH")
        p_record  = info.p_record
        p_context = info.p_context
        p_ptrs    = info.p_ptrs
        saved_esp = info.saved_esp
        removeVEHHandlers(em)
        print(f"[VEH]   SEH fallthrough: p_record=0x{p_record:08X}  "
              f"p_context=0x{p_context:08X}  p_ptrs=0x{p_ptrs:08X}  "
              f"sp=0x{(saved_esp or 0):016X}")
        if saved_esp is not None:
            em.esp_override = saved_esp
        dispatchSEH(uc, em)
        return

    hv = handlers[info.veh_index]
    h  = HandlesDict.get(hv)
    if h is None or hv in info.run_VEH:
        info.veh_index += 1
        return vehCallNext(uc, em)

    handler_va = h.data["handlerFunc"]

    if is64:
        # x64 fastcall: first arg in RCX, shadow space + return address on stack
        rsp = uc.reg_read(UC_X86_REG_RSP)
        rsp -= 8;  uc.mem_write(rsp, VEH_RETURN_ADDR_64.to_bytes(8, 'little'))  # return addr
        rsp -= 32  # shadow space (32 bytes, per Microsoft x64 ABI)
        uc.reg_write(UC_X86_REG_RSP, rsp)
        uc.reg_write(UC_X86_REG_RCX, info.p_ptrs)   # EXCEPTION_POINTERS* → RCX
        uc.reg_write(UC_X86_REG_RIP, handler_va)
        print(f"[VEH]   RIP set to 0x{handler_va:016X}  RSP=0x{rsp:016X}  RCX=0x{info.p_ptrs:016X}")
    else:
        esp = uc.reg_read(UC_X86_REG_ESP)
        esp -= 4;  uc.mem_write(esp, info.p_ptrs.to_bytes(4, 'little'))
        esp -= 4;  uc.mem_write(esp, VEH_RETURN_ADDR.to_bytes(4, 'little'))
        uc.reg_write(UC_X86_REG_ESP, esp)
        uc.reg_write(UC_X86_REG_EIP, handler_va)
        print(f"[VEH]   EIP set to 0x{handler_va:08X}  ESP set to 0x{esp:08X}")

    info.run_VEH.add(hv)


def continueVEH(uc, em):
    is64    = (em.arch == 64)
    ret_val = uc.reg_read(UC_X86_REG_RAX if is64 else UC_X86_REG_EAX)
    info    = exceptionStack[-1]
    print(f"[VEH] continueVEH: {'RAX' if is64 else 'EAX'}=0x{ret_val:08X}")

    if ret_val == FILTER_CONTINUE_EXECUTION:
        record = readExceptionRecord(uc, info.p_record, em.arch)
        removeVEHHandlers(em)
        if record.ExceptionFlags & 0x1:
            saved_esp = info.saved_esp
            prev_pc   = info.except_addr
            parent    = info.p_record
            exceptionStack.pop()
            raiseNoncontinuable(uc, em, prev_pc, saved_esp, parent)
            return
        p_record, p_context, p_ptrs = info.p_record, info.p_context, info.p_ptrs
        dispatched = dispatchVCH(uc, em)
        if not dispatched:
            exceptionStack.pop()
            ctx = readContext(uc, p_context, em.arch)
            restoreContext(uc, ctx, em.arch)
        return

    print(f"[VEH]   handler returned EXCEPTION_CONTINUE_SEARCH — advancing")
    info.veh_index += 1
    vehCallNext(uc, em)


# ════════════════════════════════════════════════════════════════════════════
# VCH  –  arch-agnostic
# ════════════════════════════════════════════════════════════════════════════

def dispatchVCH(uc, em):
    info  = exceptionStack[-1]
    is64  = (em.arch == 64)
    handlers = em.vchHandlers

    print(f"[VCH] dispatchVCH called")
    print(f"[VCH]   except_code    = 0x{info.except_code:08X}")
    print(f"[VCH]   except_flags   = 0x{info.except_flags:08X}")
    print(f"[VCH]   except_address = 0x{info.except_addr:08X}")
    print(f"[VCH]   handler count  = {len(handlers)}")

    if not handlers:
        print("[VCH]   no VCH handlers — resuming execution directly")
        return False

    for i, hv in enumerate(handlers):
        h = HandlesDict.get(hv)
        if h is None:
            continue
        h.data["refCount"] += 1
        fn = h.data["handlerFunc"]
        print(f"[VCH]   handler[{i}] = handle=0x{hv:08X}  func=0x{fn:08X}")

    try:
        print(f"[VCH]: p_record=0x{info.p_record:08X}  p_context=0x{info.p_context:08X}  "
              f"p_ptrs=0x{info.p_ptrs:08X}")
        vchCallNext(uc, em)
        return True
    except Exception as e:
        print(f"[VCH]   dispatchVCH EXCEPTION: {e}")
        print(traceback.format_exc())
        return False


def vchCallNext(uc, em):
    handlers = em.vchHandlers
    info     = exceptionStack[-1]
    is64     = (em.arch == 64)

    print(f"[VCH] vchCallNext: index={info.vch_index}  total={len(handlers)}")

    if info.vch_index >= len(handlers):
        print(f"[VCH]   exhausted all VCH handlers — resuming execution")
        removeVCHHandlers(em)
        ctx = readContext(uc, info.p_context, em.arch)
        restoreContext(uc, ctx, em.arch)
        exceptionStack.pop()
        print(f"[VCH]   context restored — resuming execution")
        return

    hv = handlers[info.vch_index]
    h  = HandlesDict.get(hv)
    if h is None or hv in info.run_VCH:
        info.vch_index += 1
        return vchCallNext(uc, em)

    info.run_VCH.add(hv)
    handler_va = h.data["handlerFunc"]

    if is64:
        rsp = uc.reg_read(UC_X86_REG_RSP)
        rsp -= 8;  uc.mem_write(rsp, VCH_RETURN_ADDR_64.to_bytes(8, 'little'))
        rsp -= 32  # shadow space
        uc.reg_write(UC_X86_REG_RSP, rsp)
        uc.reg_write(UC_X86_REG_RCX, info.p_ptrs)
        uc.reg_write(UC_X86_REG_RIP, handler_va)
        print(f"[VCH]   RIP=0x{handler_va:016X}  RSP=0x{rsp:016X}  RCX=0x{info.p_ptrs:016X}")
    else:
        esp = uc.reg_read(UC_X86_REG_ESP)
        esp -= 4;  uc.mem_write(esp, info.p_ptrs.to_bytes(4, 'little'))
        esp -= 4;  uc.mem_write(esp, VCH_RETURN_ADDR.to_bytes(4, 'little'))
        uc.reg_write(UC_X86_REG_ESP, esp)
        uc.reg_write(UC_X86_REG_EIP, handler_va)
        print(f"[VCH]   EIP=0x{handler_va:08X}  ESP=0x{esp:08X}")


def continueVCH(uc, em):
    is64    = (em.arch == 64)
    ret_val = C.c_int32(uc.reg_read(UC_X86_REG_RAX if is64 else UC_X86_REG_EAX)).value
    info    = exceptionStack[-1]

    if ret_val < 0:   # FILTER_CONTINUE_EXECUTION
        record = readExceptionRecord(uc, info.p_record, em.arch)
        ctx    = readContext(uc, info.p_context, em.arch)
        removeVCHHandlers(em)
        if record.ExceptionFlags & 0x1:
            saved_esp = info.saved_esp
            prev_pc   = info.except_addr
            parent    = info.p_record
            exceptionStack.pop()
            raiseNoncontinuable(uc, em, prev_pc, saved_esp, parent)
            return
        restoreContext(uc, ctx, em.arch)
        exceptionStack.pop()
        return

    info.vch_index += 1
    vchCallNext(uc, em)


def removeVCHHandlers(em):
    kept = []
    for hv in em.vchHandlers:
        h = HandlesDict.get(hv)
        if h is None:
            continue
        h.data["refCount"] -= 1
        if removableHandle(h):
            h.forceHandleRelease()
        else:
            kept.append(hv)
    em.vchHandlers = kept


def removeVEHHandlers(em):
    kept = []
    for hv in em.vehHandlers:
        h = HandlesDict.get(hv)
        if h is None:
            continue
        h.data["refCount"] -= 1
        if removableHandle(h):
            h.forceHandleRelease()
        else:
            kept.append(hv)
    em.vehHandlers = kept


def removableHandle(handle):
    if handle is None:
        return False
    return (handle.data["refCount"] <= 0) and (handle.data["removed"] == True)


# ════════════════════════════════════════════════════════════════════════════
# SEH dispatch  –  thin router
# ════════════════════════════════════════════════════════════════════════════

def dispatchSEH(uc, em):
    if em.arch == 64:
        return dispatchSEH64(uc, em)
    return dispatchSEH32(uc, em)


def continueSEH(uc, em):
    if em.arch == 64:
        continueSEH64(uc, em)
    else:
        continueSEH32(uc, em)


# ════════════════════════════════════════════════════════════════════════════
# x64 prologue simulation + frame helpers
# ════════════════════════════════════════════════════════════════════════════

UWOP_PUSH_NONVOL    = 0
UWOP_ALLOC_LARGE    = 1
UWOP_ALLOC_SMALL    = 2
UWOP_SET_FPREG      = 3
UWOP_SAVE_NONVOL    = 4
UWOP_SAVE_NONVOL_FAR= 5
UWOP_SAVE_XMM128    = 8
UWOP_SAVE_XMM128_FAR= 9
UWOP_PUSH_MACHFRAME = 10
UWOP_EPILOG         = 11

UNWIND_REG_TO_UC = {
    0: "UC_X86_REG_RAX", 1: "UC_X86_REG_RCX", 2: "UC_X86_REG_RDX",
    3: "UC_X86_REG_RBX", 4: "UC_X86_REG_RSP", 5: "UC_X86_REG_RBP",
    6: "UC_X86_REG_RSI", 7: "UC_X86_REG_RDI", 8: "UC_X86_REG_R8",
    9: "UC_X86_REG_R9",  10:"UC_X86_REG_R10",11: "UC_X86_REG_R11",
    12:"UC_X86_REG_R12", 13:"UC_X86_REG_R13",14: "UC_X86_REG_R14",
    15:"UC_X86_REG_R15",
}

# DISPATCHER_CONTEXT field offsets (winnt.h)
DC_ControlPc        = 0x00
DC_ImageBase        = 0x08
DC_FunctionEntry    = 0x10
DC_EstablisherFrame = 0x18
DC_TargetIp         = 0x20
DC_ContextRecord    = 0x28
DC_LanguageHandler  = 0x30
DC_HandlerData      = 0x38
DC_HistoryTable     = 0x40
DC_ScopeIndex       = 0x48
DC_SIZE             = 0x50

SCOPE_ENTRY_SIZE    = 16


def simulateProlog(unwindInfo, faultOffsetInFunc):
    """
    Walk UnwindCodes in forward execution order, applying only ops whose
    CodeOffset <= faultOffsetInFunc.
    Returns dict: rspDelta, frameReg, frameRegRspDelta, prologComplete, opsApplied.
    """
    codes        = list(getattr(unwindInfo, "UnwindCodes", None) or [])
    sizeOfProlog = int(getattr(unwindInfo, "SizeOfProlog", 0) or 0)
    rspDelta           = 0
    frameReg           = None
    frameRegRspDelta   = None
    opsApplied         = 0

    for code in reversed(codes):
        try:
            op          = int(code.struct.UnwindOp)
            codeOffset  = int(code.struct.CodeOffset)
        except Exception:
            continue
        if codeOffset > faultOffsetInFunc:
            break
        if op == UWOP_PUSH_NONVOL:
            rspDelta -= 8;  opsApplied += 1
        elif op == UWOP_ALLOC_LARGE:
            rspDelta -= int(code.get_alloc_size());  opsApplied += 1
        elif op == UWOP_ALLOC_SMALL:
            rspDelta -= int(code.get_alloc_size());  opsApplied += 1
        elif op == UWOP_SET_FPREG:
            frameReg         = int(getattr(unwindInfo, "FrameRegister", 0) or 0)
            frameRegRspDelta = rspDelta
            opsApplied += 1
        elif op == UWOP_PUSH_MACHFRAME:
            rspDelta -= 48 if int(getattr(code.struct, "OpInfo", 0) or 0) else 40
            opsApplied += 1

    return {
        "rspDelta":         rspDelta,
        "frameReg":         frameReg,
        "frameRegRspDelta": frameRegRspDelta,
        "prologComplete":   faultOffsetInFunc >= sizeOfProlog,
        "opsApplied":       opsApplied,
    }


def getEstablisherFrame(uc, entry, faultRva, currentRsp):
    """
    Compute EstablisherFrame (RSP value after function prologue).
    Returns absolute VA or None on error.
    """
    from unicorn.x86_const import __dict__ as x86Dict

    ui = entry.get("_unwind_info_obj")
    if ui is None:
        print(f"[SEH64] getEstablisherFrame: no UnwindInfo begin_rva=0x{entry.get('begin_rva',0):x}")
        return None

    faultOffset = faultRva - int(entry["begin_rva"])
    if faultOffset < 0:
        return None

    sim = simulateProlog(ui, faultOffset)
    full_sim = simulateProlog(ui, int(getattr(ui, "SizeOfProlog", 0) or 0))
    remaining = full_sim["rspDelta"] - sim["rspDelta"]
    print(f"[SEH64]   fault_offset={faultOffset}  sim.rspDelta={sim['rspDelta']}  "
          f"full.rspDelta={full_sim['rspDelta']}  remaining={remaining}")
    
    if sim["frameReg"] is not None:
        regName  = UNWIND_REG_TO_UC.get(sim["frameReg"])
        regConst = x86Dict.get(regName) if regName else None
        if regConst is None:
            print(f"[SEH64] getEstablisherFrame: unknown frame reg {sim['frameReg']}")
            return None
        val = uc.reg_read(regConst)
        print(f"[SEH64]   EstablisherFrame from frame reg {regName}=0x{val:016X}")
        return val & 0xFFFFFFFFFFFFFFFF

    fullSim    = simulateProlog(ui, int(getattr(ui, "SizeOfProlog", 0) or 0))
    remaining  = fullSim["rspDelta"] - sim["rspDelta"]
    establisher = (currentRsp + remaining) & 0xFFFFFFFFFFFFFFFF
    if remaining != 0:
        print(f"[SEH64]   EstablisherFrame: mid-prolog, adjusting RSP by {remaining} → 0x{establisher:016X}")
    else:
        print(f"[SEH64]   EstablisherFrame=0x{establisher:016X} (post-prolog RSP)")
    return establisher


def handlerDataRva(entry):
    """RVA of HandlerData (SCOPE_TABLE) in the UNWIND_INFO blob."""
    unwindRva  = int(entry.get("unwind_rva", 0))
    countCodes = int(entry.get("count_of_codes") or 0)
    codeSlots  = (countCodes + 1) & ~1
    return unwindRva + 4 + codeSlots * 2 + 4


def writeDispatcherContext(uc, dcVa, controlPc, imageBase, functionEntryVa,
                           establisher, pContext, handlerVa, handlerDataVa):
    """Write DISPATCHER_CONTEXT (0x50 bytes) to emulated memory."""
    blob = bytearray(DC_SIZE)
    def wr64(off, val):
        struct.pack_into("<Q", blob, off, val & 0xFFFFFFFFFFFFFFFF)
    def wr32(off, val):
        struct.pack_into("<I", blob, off, val & 0xFFFFFFFF)
    wr64(DC_ControlPc,        controlPc)
    wr64(DC_ImageBase,        imageBase)
    wr64(DC_FunctionEntry,    functionEntryVa)
    wr64(DC_EstablisherFrame, establisher)
    wr64(DC_TargetIp,         0)
    wr64(DC_ContextRecord,    pContext)
    wr64(DC_LanguageHandler,  handlerVa)
    wr64(DC_HandlerData,      handlerDataVa)
    wr64(DC_HistoryTable,     0)
    wr32(DC_ScopeIndex,       0)
    wr32(DC_SIZE - 4,         0)
    uc.mem_write(dcVa, bytes(blob))


def callSEHHandler64(uc, em, handlerVa, dcVa):
    """
    Set up x64 fastcall arguments and transfer to the exception handler.
    __C_specific_handler(ExceptionRecord*, EstablisherFrame, Context*, DispatcherContext*)
    Args go in RCX, RDX, R8, R9; 32-byte shadow space + sentinel return address on stack.
    """
    from unicorn.x86_const import (
        UC_X86_REG_RSP, UC_X86_REG_RIP,
        UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9,
    )
    info = exceptionStack[-1]
    rsp  = uc.reg_read(UC_X86_REG_RSP)
    rsp -= 8;   uc.mem_write(rsp, SEH_RETURN_ADDR_64.to_bytes(8, 'little'))
    rsp -= 32   # shadow space
    rsp &= ~0xF
    uc.reg_write(UC_X86_REG_RSP, rsp)
    uc.reg_write(UC_X86_REG_RCX, info.p_record)
    uc.reg_write(UC_X86_REG_RDX, info.establisher_frame)
    uc.reg_write(UC_X86_REG_R8,  info.p_context)
    uc.reg_write(UC_X86_REG_R9,  dcVa)
    uc.reg_write(UC_X86_REG_RIP, handlerVa)
    print(f"[SEH64]   callSEHHandler64 → 0x{handlerVa:016X}  RSP=0x{rsp:016X}")
    print(f"[SEH64]     RCX=0x{info.p_record:016X}  RDX=0x{info.establisher_frame:016X}")
    print(f"[SEH64]     R8=0x{info.p_context:016X}  R9=0x{dcVa:016X}")


# ════════════════════════════════════════════════════════════════════════════
# x64 SEH  –  table-based (.pdata lookup)
# ════════════════════════════════════════════════════════════════════════════

def dispatchSEH64(uc, em):
    from unicorn.x86_const import UC_X86_REG_RIP, UC_X86_REG_RSP

    print(f"[SEH64] dispatchSEH64")
    info = exceptionStack[-1]
    rip  = uc.reg_read(UC_X86_REG_RIP)
    rsp  = uc.reg_read(UC_X86_REG_RSP)
    print(f"[SEH64]   RIP=0x{rip:016X}  RSP=0x{rsp:016X}")

    try:
        from .peInfo import maps, peDict

        # ── 1. owning module ─────────────────────────────────────────────
        owner = maps.containsAddr(rip)
        if owner is None:
            print(f"[SEH64]   RIP not in any mapped module — unhandled")
            return dispatchUnhandled(uc, em)

        mod_name = owner.get("name", "")
        pe_info  = peDict.get(mod_name) or peDict.get(mod_name.lower())
        if pe_info is None or not getattr(pe_info, "pdata_present", False):
            print(f"[SEH64]   '{mod_name}' has no .pdata — unhandled")
            return dispatchUnhandled(uc, em)

        em_base = int(getattr(pe_info, "emBase", 0) or 0)
        rva     = rip - em_base
        print(f"[SEH64]   module='{mod_name}'  emBase=0x{em_base:016X}  RVA=0x{rva:08X}")

        # ── 2. RUNTIME_FUNCTION lookup ───────────────────────────────────
        entry = pe_info.findRuntimeFunction(rva)
        if entry is None:
            print(f"[SEH64]   no RUNTIME_FUNCTION for RVA 0x{rva:08X} — unhandled")
            return dispatchUnhandled(uc, em)

        print(f"[SEH64]   RF begin=0x{entry['begin_rva']:08X} end=0x{entry['end_rva']:08X}")

        # ── 3. follow CHAININFO ──────────────────────────────────────────
        for hop in range(32):
            if not entry.get("has_chaininfo"):
                break
            chain_rva  = entry.get("chain_function_rva")
            next_entry = pe_info.pdata_by_begin.get(chain_rva) if chain_rva else None
            if next_entry is None:
                print(f"[SEH64]   broken CHAININFO — unhandled")
                return dispatchUnhandled(uc, em)
            print(f"[SEH64]   chain hop {hop+1} → begin=0x{next_entry['begin_rva']:08X}")
            entry = next_entry
        else:
            print(f"[SEH64]   CHAININFO loop limit — unhandled")
            return dispatchUnhandled(uc, em)

        # ── 4. handler check ─────────────────────────────────────────────
        if not (entry.get("has_ehandler") or entry.get("has_uhandler")):
            print(f"[SEH64]   no EHANDLER/UHANDLER — unhandled")
            return dispatchUnhandled(uc, em)

        handler_rva = entry.get("exception_handler_rva") or 0
        if not handler_rva:
            print(f"[SEH64]   exception_handler_rva=0 — unhandled")
            return dispatchUnhandled(uc, em)

        handler_va      = em_base + handler_rva
        handler_data_va = em_base + handlerDataRva(entry)
        print(f"[SEH64]   handler=0x{handler_va:016X}  HandlerData=0x{handler_data_va:016X}")

        # ── 5. EstablisherFrame ──────────────────────────────────────────
        establisher = getEstablisherFrame(uc, entry, rva, rsp)
        if establisher is None:
            print(f"[SEH64]   could not compute EstablisherFrame — unhandled")
            return dispatchUnhandled(uc, em)

        info.establisher_frame = establisher
        info.frame             = establisher
        info.scope_ptr         = handler_data_va
        info.scope_header      = em_base

        print(f"[SEH64]   EstablisherFrame=0x{establisher:016X}")

        # ── 6. allocate DISPATCHER_CONTEXT ──────────────────────────────
        dcVa = exceptionAlloc(uc, DC_SIZE)
        if not dcVa:
            print(f"[SEH64]   DISPATCHER_CONTEXT alloc failed — unhandled")
            return dispatchUnhandled(uc, em)

        writeDispatcherContext(uc, dcVa, rip, em_base, 0,
                               establisher, info.p_context,
                               handler_va, handler_data_va)
        print(f"[SEH64]   DISPATCHER_CONTEXT @ 0x{dcVa:016X}")

        # ── 7. call the handler ──────────────────────────────────────────
        callSEHHandler64(uc, em, handler_va, dcVa)
        return True

    except Exception as e:
        print(f"[SEH64]   dispatchSEH64 EXCEPTION: {e}")
        print(traceback.format_exc())
        return dispatchUnhandled(uc, em)


def continueSEH64(uc, em):
    from unicorn.x86_const import UC_X86_REG_RAX, UC_X86_REG_RSP, UC_X86_REG_RIP
    global outFile

    if not exceptionStack:
        print("[SEH64] continueSEH64: exceptionStack is empty — stopping")
        uc.emu_stop()
        return

    info    = exceptionStack[-1]
    ret_val = uc.reg_read(UC_X86_REG_RAX) & 0xFFFFFFFF
    rsp     = uc.reg_read(UC_X86_REG_RSP)
    print(f"[SEH64] continueSEH64: RAX(disp)=0x{ret_val:x}  RSP=0x{rsp:016X}")

    try:
        # ── filter returned ──────────────────────────────────────────────
        if info.in_filter:
            eh64FilterReturned(uc, em)
            return

        # ── __finally returned (x64 unwind executor) ──────────────────────
        if info.in_finally and info.continuation is not None:
            continueUnwind64(uc, em)
            return

        # ── UnhandledExceptionFilter returned ────────────────────────────
        if info.in_unhandled_filter:
            info.in_unhandled_filter = False
            ret_val_full = uc.reg_read(UC_X86_REG_RAX) & 0xFFFFFFFF
            print(f"[SEH64] UEF returned 0x{ret_val_full:x}")
            if ret_val_full == 0xFFFFFFFF:
                from beast.beast.DLLs.emu_helpers.structures import readContext, readExceptionRecord, restoreContext
                ctx = readContext(uc, info.p_context, em.arch)
                rec = readExceptionRecord(uc, info.p_record, em.arch)
                if rec.ExceptionFlags & 0x1:
                    prev_pc   = info.prev_pc
                    saved_rsp = info.saved_esp
                    parent    = info.p_record
                    exceptionStack.pop()
                    raiseNoncontinuable(uc, em, prev_pc, saved_rsp, parent)
                    return
                uc.mem_write(info.p_context, bytes(ctx))
                dispatched = dispatchVCH(uc, em)
                if not dispatched:
                    exceptionStack.pop()
                    restoreContext(uc, ctx, em.arch)
                    print(f"[SEH64] context restored — resuming at 0x{ctx.Rip:016X}")
            elif ret_val_full == 0:
                print("[SEH64] UEF: CONTINUE_SEARCH — stopping")
                outFile.write("[SEH64] UEF: CONTINUE_SEARCH — stopping")
                exceptionStack.pop()
                uc.emu_stop()
            else:
                print(f"[SEH64] UEF: EXECUTE_HANDLER — terminating")
                outFile.write(f"[SEH64] UEF: EXECUTE_HANDLER — terminating")
                exceptionStack.pop()
                uc.emu_stop()
            return

        # ── __C_specific_handler returned disposition ─────────────────────
        if ret_val == DISP_CONTINUE_EXECUTION:
            from beast.beast.DLLs.emu_helpers.structures import readContext, readExceptionRecord, restoreContext
            print("[SEH64] ExceptionContinueExecution")
            ctx = readContext(uc, info.p_context, em.arch)
            rec = readExceptionRecord(uc, info.p_record, em.arch)
            if rec.ExceptionFlags & 0x1:
                prev_pc   = info.prev_pc
                saved_rsp = info.saved_esp
                parent    = info.p_record
                exceptionStack.pop()
                raiseNoncontinuable(uc, em, prev_pc, saved_rsp, parent)
                return
            uc.mem_write(info.p_context, bytes(ctx))
            dispatched = dispatchVCH(uc, em)
            if not dispatched:
                exceptionStack.pop()
                restoreContext(uc, ctx, em.arch)
                print("[SEH64] context restored — resuming execution")

        elif ret_val == DISP_CONTINUE_SEARCH:
            print("[SEH64] ExceptionContinueSearch — falling to dispatchUnhandled")
            dispatchUnhandled(uc, em)

        elif ret_val in (DISP_NESTED_EXCEPTION, DISP_COLLIDED_UNWIND):
            print(f"[SEH64] disposition {ret_val} (nested/collided) — falling to dispatchUnhandled")
            dispatchUnhandled(uc, em)

        else:
            print(f"[SEH64] unexpected disposition 0x{ret_val:x} — stopping")
            exceptionStack.pop()
            uc.emu_stop()

    except Exception as e:
        print(f"[SEH64] continueSEH64 EXCEPTION: {e}")
        print(traceback.format_exc())


# ════════════════════════════════════════════════════════════════════════════
# x64 scope table walker  (inline fallback — not wired by default;
# dispatchSEH64 calls __C_specific_handler directly via callSEHHandler64)
# ════════════════════════════════════════════════════════════════════════════

def eh64TryScope(uc, em):
    from unicorn.x86_const import UC_X86_REG_RSP, UC_X86_REG_RIP, UC_X86_REG_RCX, UC_X86_REG_RDX

    info     = exceptionStack[-1]
    em_base  = info.scope_header
    scope_va = info.scope_ptr
    fault_rva = info.except_addr - em_base

    print(f"[SEH64] eh64TryScope: fault_rva=0x{fault_rva:08X}  scope_table=0x{scope_va:016X}")
    entries = readScopeTable64(uc, em_base, scope_va)
    print(f"[SEH64]   {len(entries)} scope entries")

    for i in range(info.scope_index64, len(entries)):
        begin, end, handler_addr_rva, jump_target_rva = entries[i]
        if not (begin <= fault_rva < end):
            continue
        print(f"[SEH64]   entry[{i}]: begin=0x{begin:x} end=0x{end:x} "
              f"handler_addr=0x{handler_addr_rva:x} jump=0x{jump_target_rva:x}")
        if handler_addr_rva == 0:
            continue
        if handler_addr_rva == 1:
            info.scope_index64 = i
            eh64AcceptHandlerDirect(uc, em, em_base, jump_target_rva, info.establisher_frame)
            return
        filter_va = em_base + handler_addr_rva
        info.scope_index64 = i
        info.in_filter     = True
        info.redirect_eip  = jump_target_rva
        rsp = uc.reg_read(UC_X86_REG_RSP)
        rsp -= 8
        uc.mem_write(rsp, SEH_RETURN_ADDR_64.to_bytes(8, 'little'))
        rsp -= 32
        rsp &= ~0xF
        uc.reg_write(UC_X86_REG_RSP, rsp)
        uc.reg_write(UC_X86_REG_RCX, info.p_ptrs)
        uc.reg_write(UC_X86_REG_RDX, info.establisher_frame)
        uc.reg_write(UC_X86_REG_RIP, filter_va)
        print(f"[SEH64]   calling filter @ 0x{filter_va:016X}")
        return

    print(f"[SEH64]   no matching scope entry — CONTINUE_SEARCH")
    dispatchUnhandled(uc, em)


def eh64FilterReturned(uc, em):
    from unicorn.x86_const import UC_X86_REG_RAX
    from beast.beast.DLLs.emu_helpers.structures import readContext, readExceptionRecord, restoreContext

    info           = exceptionStack[-1]
    info.in_filter = False
    filter_result  = C.c_int32(uc.reg_read(UC_X86_REG_RAX)).value
    em_base        = info.scope_header

    print(f"[SEH64] eh64FilterReturned: result={filter_result}")

    if filter_result > 0:
        entries = readScopeTable64(uc, em_base, info.scope_ptr)
        if info.scope_index64 >= len(entries):
            print(f"[SEH64]   scope_index64 out of range — stopping")
            exceptionStack.pop()
            uc.emu_stop()
            return
        _, _, _, jump_target_rva = entries[info.scope_index64]
        eh64AcceptHandlerDirect(uc, em, em_base, jump_target_rva, info.establisher_frame)

    elif filter_result == 0:
        info.scope_index64 += 1
        eh64TryScope(uc, em)

    else:
        ctx = readContext(uc, info.p_context, em.arch)
        rec = readExceptionRecord(uc, info.p_record, em.arch)
        if rec.ExceptionFlags & 0x1:
            prev_pc   = info.prev_pc
            saved_rsp = info.saved_esp
            parent    = info.p_record
            exceptionStack.pop()
            raiseNoncontinuable(uc, em, prev_pc, saved_rsp, parent)
            return
        uc.mem_write(info.p_context, bytes(ctx))
        dispatched = dispatchVCH(uc, em)
        if not dispatched:
            exceptionStack.pop()
            restoreContext(uc, ctx, em.arch)
            print(f"[SEH64]   context restored — resuming execution")


def eh64AcceptHandlerDirect(uc, em, em_base, jump_target_rva, establisher_frame):
    from unicorn.x86_const import UC_X86_REG_RSP, UC_X86_REG_RIP
    from .sharemu import resetStackCleanup

    handler_va = em_base + jump_target_rva
    print(f"[SEH64] eh64AcceptHandlerDirect → 0x{handler_va:016X}  RSP=0x{establisher_frame:016X}")
    uc.reg_write(UC_X86_REG_RSP, establisher_frame)
    uc.reg_write(UC_X86_REG_RIP, handler_va)
    resetStackCleanup()
    exceptionStack.pop()


# ════════════════════════════════════════════════════════════════════════════
# x64 unwind  —  rtlUnwindChain64 + executor
# ════════════════════════════════════════════════════════════════════════════

def continueUnwind64(uc, em):
    """Called when UNWIND_RETURN_ADDR_64 is hit and in_finally is True."""
    if not exceptionStack:
        print("[UNWIND64] continueUnwind64: empty stack")
        return
    info = exceptionStack[-1]
    if not info.in_finally:
        print("[UNWIND64] continueUnwind64: in_finally is False — ignoring")
        return
    info.in_finally = False
    cont = info.continuation
    if cont is None:
        print("[UNWIND64] continueUnwind64: no continuation")
        return
    info.continuation = None
    cont(uc, em)


def unwindExecuteNext64(uc, em, info, target_frame, target_ip, return_value):
    """Drive the x64 __finally queue.  Stores itself as info.continuation."""
    from unicorn.x86_const import UC_X86_REG_RSP, UC_X86_REG_RIP, UC_X86_REG_RAX
    from .sharemu import resetStackCleanup

    if not info.queue:
        uc.reg_write(UC_X86_REG_RAX, return_value & 0xFFFFFFFFFFFFFFFF)
        if target_frame:
            uc.reg_write(UC_X86_REG_RSP, target_frame)
        if target_ip:
            uc.reg_write(UC_X86_REG_RIP, target_ip)
        resetStackCleanup()
        print(f"[UNWIND64] queue drained → 0x{target_ip:016X}  RSP=0x{target_frame:016X}")
        info.in_finally   = False
        info.continuation = None
        if exceptionStack and exceptionStack[-1] is info:
            exceptionStack.pop()
        return

    establisher_frame, finally_va = info.queue.pop(0)
    print(f"[UNWIND64] executing __finally @ 0x{finally_va:016X}  "
          f"establisher=0x{establisher_frame:016X}  remaining={len(info.queue)}")

    # x64 __finally: RSP = establisher_frame, push 8-byte sentinel, jump
    rsp = establisher_frame
    rsp -= 8
    uc.mem_write(rsp, UNWIND_RETURN_ADDR_64.to_bytes(8, 'little'))
    uc.reg_write(UC_X86_REG_RSP, rsp)
    uc.reg_write(UC_X86_REG_RIP, finally_va)
    info.in_finally = True

    def resumeContinuation(uc2, em2):
        unwindExecuteNext64(uc2, em2, info, target_frame, target_ip, return_value)
    info.continuation = resumeContinuation


def readScopeTable64(uc, handler_data_va):
    try:
        count = struct.unpack_from("<I", bytes(uc.mem_read(handler_data_va, 4)))[0]
        if count > 256:
            count = 256
        entries = []
        base = handler_data_va + 4
        for i in range(count):
            raw = bytes(uc.mem_read(base + i * 16, 16))
            entries.append(struct.unpack_from("<IIII", raw))
        return entries
    except Exception as e:
        print(f"[UNWIND64] readScopeTable64 @ 0x{handler_data_va:016X}: {e}")
        return []


def handlerDataVa64(entry, em_base):
    unwind_rva  = int(entry.get("unwind_rva", 0))
    count_codes = int(entry.get("count_of_codes") or 0)
    code_slots  = (count_codes + 1) & ~1
    return em_base + unwind_rva + 4 + code_slots * 2 + 4


def resolveChain(pe_info, entry):
    for _ in range(32):
        if not entry.get("has_chaininfo"):
            return entry
        chain_rva  = entry.get("chain_function_rva")
        next_entry = pe_info.pdata_by_begin.get(chain_rva) if chain_rva else None
        if next_entry is None:
            return entry
        entry = next_entry
    return entry


def collectFinallys64(uc, pe_info, em_base, pdata_entry,
                                    control_pc_rva, establisher_frame):
    real_entry = resolveChain(pe_info, pdata_entry)
    if not (real_entry.get("has_uhandler") or real_entry.get("has_ehandler")):
        return []
    hd_va   = handlerDataVa64(real_entry, em_base)
    scopes  = readScopeTable64(uc, hd_va)
    finallys = []
    for begin_rva, end_rva, handler_addr_rva, jump_target_rva in scopes:
        if handler_addr_rva != 0:
            continue
        if jump_target_rva == 0:
            continue
        if not (begin_rva <= control_pc_rva < end_rva):
            continue
        finally_va = em_base + jump_target_rva
        print(f"[UNWIND64]   __finally @ 0x{finally_va:016X}  "
              f"scope=[0x{begin_rva:x},0x{end_rva:x})")
        finallys.append((establisher_frame, finally_va))
    return finallys


def rtlUnwindChain64(uc, em, target_frame, p_exc_record,
                     return_value, hook_rsp, target_ip=0):
    from unicorn.x86_const import UC_X86_REG_RIP, UC_X86_REG_RSP, UC_X86_REG_RAX
    from .peInfo import maps, peDict

    print(f"[UNWIND64] rtlUnwindChain64  target_frame=0x{target_frame:016X}  "
          f"target_ip=0x{target_ip:016X}  return_value=0x{return_value:016X}")

    pushed_synthetic = False
    if not exceptionStack:
        exceptionStack.append(ExceptionDispatch(
            p_record  = p_exc_record,
            saved_esp = uc.reg_read(UC_X86_REG_RSP),
        ))
        pushed_synthetic = True
    info = exceptionStack[-1]

    unwind_queue        = []
    current_rip         = info.except_addr
    current_establisher = info.establisher_frame

    for frame_num in range(64):
        owner = maps.containsAddr(current_rip)
        if owner is None:
            break
        mod_name = owner.get("name", "")
        pe_info  = peDict.get(mod_name) or peDict.get(mod_name.lower())
        if pe_info is None or not getattr(pe_info, "pdata_present", False):
            break
        em_base     = int(getattr(pe_info, "emBase", 0) or 0)
        rip_rva     = current_rip - em_base
        pdata_entry = pe_info.findRuntimeFunction(rip_rva)
        if pdata_entry is None:
            break

        print(f"[UNWIND64]   frame {frame_num}: RIP=0x{current_rip:016X}  "
              f"RVA=0x{rip_rva:x}  establisher=0x{current_establisher:016X}")

        # stop collecting once we reach or pass the target frame
        if target_frame != 0 and current_establisher >= target_frame:
            print(f"[UNWIND64]   reached target — stop collecting")
            break

        # collect __finally blocks for this frame
        frame_finallys = collectFinallys64(
            uc, pe_info, em_base, pdata_entry, rip_rva, current_establisher)
        unwind_queue.extend(frame_finallys)

        # advance to caller: need full prologue delta to find saved return address
        real_entry = resolveChain(pe_info, pdata_entry)
        ui = real_entry.get("_unwind_info_obj")
        if ui is None:
            break
        full_sim   = simulateProlog(ui, int(getattr(ui, "SizeOfProlog", 0) or 0))
        full_delta = full_sim["rsp_delta"]   # negative

        ret_addr_slot = current_establisher + (-full_delta)
        try:
            caller_rip = struct.unpack_from("<Q", bytes(uc.mem_read(ret_addr_slot, 8)))[0]
        except Exception as e:
            print(f"[UNWIND64]   cannot read retaddr @ 0x{ret_addr_slot:016X}: {e}")
            break
        if caller_rip == 0:
            break

        caller_rsp = ret_addr_slot + 8

        # compute caller's establisher
        caller_rip_lookup = caller_rip - 1
        caller_establisher = caller_rsp
        caller_owner = maps.containsAddr(caller_rip_lookup)
        if caller_owner:
            cm = caller_owner.get("name", "")
            cp = peDict.get(cm) or peDict.get(cm.lower())
            if cp and getattr(cp, "pdata_present", False):
                c_em_base = int(getattr(cp, "emBase", 0) or 0)
                c_rva     = caller_rip_lookup - c_em_base
                c_entry   = cp.findRuntimeFunction(c_rva)
                if c_entry:
                    c_real = resolveChain(cp, c_entry)
                    c_ui   = c_real.get("_unwind_info_obj")
                    if c_ui:
                        c_sim = simulateProlog(
                            c_ui, int(getattr(c_ui, "SizeOfProlog", 0) or 0))
                        caller_establisher = caller_rsp - c_sim["rsp_delta"]

        print(f"[UNWIND64]   retaddr=0x{caller_rip:016X}  "
              f"caller_establisher=0x{caller_establisher:016X}")

        current_rip         = caller_rip - 1
        current_establisher = caller_establisher

    print(f"[UNWIND64] {len(unwind_queue)} __finally block(s) queued")

    if not unwind_queue:
        from beast.beast.DLLs.emu_helpers.structures import readContext, restoreContext
        ctx = readContext(uc, info.p_context, em.arch)
        # Override Rip and Rsp to the unwind destination before restoring
        ctx.Rip = target_ip
        ctx.Rsp = target_frame
        restoreContext(uc, ctx, em.arch)
        uc.reg_write(UC_X86_REG_RAX, return_value & 0xFFFFFFFFFFFFFFFF)
        print(f"[UNWIND64] context restored, jumping to 0x{target_ip:016X}  "
              f"RSP=0x{target_frame:016X}")
        if exceptionStack and exceptionStack[-1] is info:
            exceptionStack.pop()
        return

    info.queue      = unwind_queue
    info.in_finally = False

    unwindExecuteNext64(uc, em, info, target_frame, target_ip, return_value)





# ════════════════════════════════════════════════════════════════════════════
# x86 SEH  –  fs:[0] chain walk  (renamed from dispatchSEH / continueSEH)
# ════════════════════════════════════════════════════════════════════════════

def dispatchSEH32(uc, em):
    global outFile
    try:
        info = exceptionStack[-1]
        head = getSEHChainHead(uc, em.arch)

        print(f"[SEH-CHAIN-DUMP] fs:[0] = {hex(head)}")
        frame = head
        depth = 0
        while frame != 0xFFFFFFFF and depth < 10:
            try:
                data     = bytes(uc.mem_read(frame, 8))
                next_ptr = int.from_bytes(data[0:4], 'little')
                handler  = int.from_bytes(data[4:8], 'little')
                print(f"  frame[{depth}] @ {hex(frame)}: Next={hex(next_ptr)} Handler={hex(handler)}")
            except Exception as e:
                print(f"  frame[{depth}] @ {hex(frame)}: read failed: {e}")
                break
            frame = next_ptr
            depth += 1

        valid, reason = validateSEHChain(uc, em)
        if valid:
            print(f"[SEHOP] OK: {reason}")
        else:
            print(f"[SEHOP] REJECT: {reason}")
            if getattr(em, "sehop_enforce", False):
                print(f"[SEHOP] enforcement enabled — terminating dispatch")
                outFile.write(f"[SEHOP] enforcement enabled — terminating dispatch")
                uc.emu_stop()
                return False

        if head == SEH_CHAIN_END_32 or head == 0:
            return dispatchUnhandled(uc, em)

        info.frame = head
        reg        = readExceptionRegistration(uc, head, em.arch)
        sentinel   = getattr(em, "sehop_sentinel", SEHOP_SENTINEL_DEFAULT)
        if reg.Handler == sentinel:
            return dispatchUnhandled(uc, em)

        is_eh4 = isExceptHandler4(uc, reg.Handler, frame=head, em=em)
        is_eh3 = (not is_eh4) and isExceptHandler3(uc, reg.Handler, frame=head, em=em)
        print(f"[SEH] dispatchSEH32: head=0x{head:x} Handler=0x{reg.Handler:x} "
              f"is_eh4={is_eh4} is_eh3={is_eh3}")

        allowed, reason = validateSafeSEH(uc, em, reg.Handler)
        if not allowed:
            print(f"[SafeSEH] REJECT @ frame 0x{head:x}: {reason}")
            if getattr(em, "safeseh_enforce", False):
                outFile.write(f"[SafeSEH] enforcement enabled — terminating dispatch")
                uc.emu_stop()
                return False
        else:
            print(f"[SafeSEH] OK @ frame 0x{head:x}: {reason}")

        if isExceptHandler4(uc, reg.Handler, frame=head, em=em):
            handleEH4(uc, em, head)
        elif isExceptHandler3(uc, reg.Handler, frame=head, em=em):
            handleEH3(uc, em, head)
        else:
            pushDispatcherMarker(uc, em, info, frame=head)
            callSEHHandler(uc, em, reg.Handler)
        return True

    except Exception as e:
        print(f"[SEH] dispatchSEH32 EXCEPTION: {e}")
        print(traceback.format_exc())
        return False


def continueSEH32(uc, em):
    global outFile
    info     = exceptionStack[-1]
    eh4      = info.is_eh4
    popDispatcherMarker(uc, em, info)
    in_filter = info.in_filter
    ret_val   = uc.reg_read(UC_X86_REG_EAX)
    esp       = uc.reg_read(UC_X86_REG_ESP)
    head      = getSEHChainHead(uc, em.arch)
    print(f"[continueSEH] EAX=0x{ret_val:x}  ESP=0x{esp:x}  fs:[0]=0x{head:x}  "
          f"frame=0x{info.frame:x}")
    try:
        next_ptr = int.from_bytes(bytes(uc.mem_read(info.frame,     4)), 'little')
        handler  = int.from_bytes(bytes(uc.mem_read(info.frame + 4, 4)), 'little')
        print(f"[continueSEH] frame contents: Next=0x{next_ptr:x}  Handler=0x{handler:x}")
    except Exception as e:
        print(f"[continueSEH] could not read frame: {e}")

    try:
        if in_filter and not eh4:
            eh3FilterReturned(uc, em)
            return
        if in_filter and eh4:
            eh4FilterReturned(uc, em)
            return

        if info.in_unhandled_filter:
            info.in_unhandled_filter = False
            ret_val = uc.reg_read(UC_X86_REG_EAX) & 0xFFFFFFFF
            print(f"[SEH] UnhandledExceptionFilter returned 0x{ret_val:x}")

            if ret_val == 0xFFFFFFFF:   # EXCEPTION_CONTINUE_EXECUTION
                ctx = readContext(uc, info.p_context, em.arch)
                rec = readExceptionRecord(uc, info.p_record, em.arch)
                if rec.ExceptionFlags & 0x1:
                    prev_pc   = info.prev_pc
                    saved_esp = info.saved_esp
                    parent    = info.p_record
                    exceptionStack.pop()
                    raiseNoncontinuable(uc, em, prev_pc, saved_esp, parent)
                    return
                uc.mem_write(info.p_context, bytes(ctx))
                print(f"[SEH] handing off to VCH dispatch")
                dispatched = dispatchVCH(uc, em)
                if not dispatched:
                    exceptionStack.pop()
                    restoreContext(uc, ctx, em.arch)
                    print(f"[SEH] context restored — resuming execution")
                    print(f"[SEH] UEF: resuming at 0x{ctx.Eip:08x}")

            elif ret_val == 0x0:
                print("[SEH] UEF: EXCEPTION_CONTINUE_SEARCH — no handler, stopping")
                outFile.write("[SEH] UEF: EXCEPTION_CONTINUE_SEARCH — no handler, stopping")
                exceptionStack.pop()
                uc.emu_stop()
            else:
                print(f"[SEH] UEF: EXCEPTION_EXECUTE_HANDLER — terminating")
                outFile.write(f"[SEH] UEF: EXCEPTION_EXECUTE_HANDLER — terminating")
                exceptionStack.pop()
                uc.emu_stop()
            return

        ret_val = uc.reg_read(UC_X86_REG_EAX)
        print(f"[SEH] continueSEH32: ret_val=0x{ret_val:x}  frame=0x{info.frame:x}  "
              f"prev_pc=0x{info.prev_pc:x}  saved_esp=0x{info.saved_esp:x}")

        if ret_val == DISP_CONTINUE_EXECUTION:
            print("[SEH] ExceptionContinueExecution")
            ctx = readContext(uc, info.p_context, em.arch)
            rec = readExceptionRecord(uc, info.p_record, em.arch)
            if rec.ExceptionFlags & 0x1:
                prev_pc   = info.prev_pc
                saved_esp = info.saved_esp
                parent    = info.p_record
                exceptionStack.pop()
                raiseNoncontinuable(uc, em, prev_pc, saved_esp, parent)
                return
            uc.mem_write(info.p_context, bytes(ctx))
            print(f"[SEH] handing off to VCH dispatch")
            dispatched = dispatchVCH(uc, em)
            if not dispatched:
                exceptionStack.pop()
                restoreContext(uc, ctx, em.arch)
                print(f"[SEH] context restored — resuming execution")

        elif ret_val == DISP_CONTINUE_SEARCH:
            reg        = readExceptionRegistration(uc, info.frame, em.arch)
            next_frame = reg.Next
            if next_frame == SEH_CHAIN_END_32 or next_frame == 0:
                dispatchUnhandled(uc, em)
            else:
                info.frame  = next_frame
                next_reg    = readExceptionRegistration(uc, next_frame, em.arch)
                sentinel    = getattr(em, "sehop_sentinel", SEHOP_SENTINEL_DEFAULT)
                if next_reg.Handler == sentinel and next_reg.Next in (SEH_CHAIN_END_32, 0):
                    print(f"[SEH] next frame 0x{next_frame:x} is SEHOP terminator — unhandled")
                    dispatchUnhandled(uc, em)
                    return
                allowed, reason = validateSafeSEH(uc, em, next_reg.Handler)
                if not allowed:
                    print(f"[SafeSEH] REJECT @ frame 0x{next_frame:x}: {reason}")
                    if getattr(em, "safeseh_enforce", False):
                        outFile.write(f"[SafeSEH] REJECT @ frame 0x{next_frame:x}: {reason}")
                        uc.emu_stop()
                        return
                if isExceptHandler4(uc, next_reg.Handler, frame=next_frame, em=em):
                    handleEH4(uc, em, next_frame)
                elif isExceptHandler3(uc, next_reg.Handler, frame=next_frame, em=em):
                    handleEH3(uc, em, next_frame)
                else:
                    pushDispatcherMarker(uc, em, info, frame=next_frame)
                    callSEHHandler(uc, em, next_reg.Handler)

        elif ret_val in (2, 3):
            reg        = readExceptionRegistration(uc, info.frame, em.arch)
            next_frame = reg.Next
            if next_frame in (SEH_CHAIN_END_32, 0):
                dispatchUnhandled(uc, em)
            else:
                info.frame = next_frame
                next_reg   = readExceptionRegistration(uc, next_frame, em.arch)
                if isExceptHandler4(uc, next_reg.Handler, frame=next_frame, em=em):
                    handleEH4(uc, em, next_frame)
                elif isExceptHandler3(uc, next_reg.Handler, frame=next_frame, em=em):
                    handleEH3(uc, em, next_frame)
                else:
                    callSEHHandler(uc, em, next_reg.Handler)
        else:
            print(f"[SEH] unexpected return value: 0x{ret_val:x} - stopping")

    except Exception as e:
        print(f"[SEH] continueSEH32 EXCEPTION: {e}")
        print(traceback.format_exc())


# ════════════════════════════════════════════════════════════════════════════
# EH3 / EH4 helpers  (x86 only — unchanged from original)
# ════════════════════════════════════════════════════════════════════════════

def getEH3VA():
    global EH3_VA
    if EH3_VA is None:
        from .peInfo import findApi
        entry = findApi('_except_handler3')
        if entry:
            EH3_VA = entry['va']
    return EH3_VA


def getEH4VA():
    global EH4_VA
    if EH4_VA is None:
        from .peInfo import findApi
        for name in ('_except_handler4', '_except_handler4_common'):
            entry = findApi(name)
            if entry:
                EH4_VA = entry['va']
                break
    return EH4_VA


def getSecurityCookie(uc, em) -> int:
    global cached_security_cookie, eh4cookieaddr
    if eh4cookieaddr is not None and eh4cookieaddr != 0:
        try:
            if em.arch == 32:
                data = bytes(uc.mem_read(eh4cookieaddr, 4))
                cached_security_cookie = struct.unpack("<I", data)[0]
            else:
                data = bytes(uc.mem_read(eh4cookieaddr, 8))
                cached_security_cookie = struct.unpack("<Q", data)[0]
            return cached_security_cookie
        except Exception as e:
            print(f"[GS] Failed to read security cookie @ 0x{eh4cookieaddr:x}: {e}")
    cached_security_cookie = 0
    return 0


def decodeScopePtr(raw: int, cookie: int):
    return (raw ^ cookie) & 0xFFFFFFFF


def isExceptHandler4(uc, handler_va: int, frame: int = 0, em=None) -> bool:
    info   = exceptionStack[-1]
    eh4_va = getEH4VA()
    if not eh4_va:
        return False
    if handler_va == eh4_va:
        info.is_eh4 = True
        return True
    try:
        stub = bytes(uc.mem_read(handler_va, 6))
        if stub[0] == 0xFF and stub[1] == 0x25:
            iat_slot = int.from_bytes(stub[2:6], 'little')
            target   = int.from_bytes(bytes(uc.mem_read(iat_slot, 4)), 'little')
            if target == eh4_va:
                info.is_eh4 = True
                return True
    except Exception:
        pass
    if frame and em is not None:
        try:
            raw_scope = int.from_bytes(bytes(uc.mem_read(frame + 0x08, 4)), 'little')
            try_level = int.from_bytes(bytes(uc.mem_read(frame + 0x0C, 4)), 'little')
            saved_ebp = int.from_bytes(bytes(uc.mem_read(frame + 0x10, 4)), 'little')
            level_valid = (try_level == 0xFFFFFFFF or try_level <= 0xFF)
            ebp_valid   = (saved_ebp > 0x1000)
            def inImage(p):
                return (0x10000 < p < 0x80000000
                        and not (0x10000000 <= p <= 0x20000000)
                        and readableMemory(uc, p, 12))
            if not inImage(raw_scope) and level_valid and ebp_valid:
                cookie  = getSecurityCookie(uc, em)
                decoded = decodeScopePtr(raw_scope, cookie)
                if cookie and inImage(decoded):
                    info.is_eh4 = True
                    return True
        except Exception as e:
            print(f"[EH4] structural check failed: {e}")
    return False


def isExceptHandler3(uc, handler_va: int, frame: int = 0, em=None) -> bool:
    info   = exceptionStack[-1]
    eh3_va = getEH3VA()
    if eh3_va and handler_va == eh3_va:
        info.is_eh3 = True
        return True
    if eh3_va:
        try:
            stub = bytes(uc.mem_read(handler_va, 6))
            if stub[0] == 0xFF and stub[1] == 0x25:
                iat_slot = int.from_bytes(stub[2:6], 'little')
                target   = int.from_bytes(bytes(uc.mem_read(iat_slot, 4)), 'little')
                if target == eh3_va:
                    eh4_va = getEH4VA()
                    if eh4_va and target == eh4_va:
                        return False
                    info.is_eh3 = True
                    return True
        except Exception:
            pass
    if frame:
        try:
            raw_scope = int.from_bytes(bytes(uc.mem_read(frame + 0x08, 4)), 'little')
            try_level = int.from_bytes(bytes(uc.mem_read(frame + 0x0C, 4)), 'little')
            saved_ebp = int.from_bytes(bytes(uc.mem_read(frame + 0x10, 4)), 'little')
            level_valid = (try_level == 0xFFFFFFFF or try_level <= 0xFF)
            ebp_valid   = (saved_ebp > 0x1000)
            def inImage(p):
                return (0x10000 < p < 0x80000000
                        and not (0x10000000 <= p <= 0x20000000)
                        and readableMemory(uc, p, 12))
            if inImage(raw_scope) and level_valid and ebp_valid:
                if em is not None:
                    cookie = getSecurityCookie(uc, em)
                    if cookie:
                        decoded = decodeScopePtr(raw_scope, cookie)
                        if inImage(decoded) and decoded != raw_scope:
                            return False
                info.is_eh3 = True
                return True
        except Exception as e:
            print(f"[EH3] structural check failed: {e}")
    return False


def eh4ValidateCookies(uc, em, scope_header: int, frame_pointer: int):
    cookie = getSecurityCookie(uc, em)
    def rd_s32(addr):
        return C.c_int32(int.from_bytes(bytes(uc.mem_read(addr, 4)), 'little')).value
    def rd_u32(addr):
        return int.from_bytes(bytes(uc.mem_read(addr, 4)), 'little')
    try:
        gs_off  = rd_s32(scope_header + 0x00)
        gs_xoff = rd_s32(scope_header + 0x04)
        eh_off  = rd_s32(scope_header + 0x08)
        eh_xoff = rd_s32(scope_header + 0x0C)
        if gs_off != -2:
            gs_slot    = (frame_pointer + gs_off)  & 0xFFFFFFFF
            gs_xor_addr = (frame_pointer + gs_xoff) & 0xFFFFFFFF
            gs_val     = rd_u32(gs_slot)
            gs_decoded = (gs_val ^ gs_xor_addr) & 0xFFFFFFFF
            if gs_decoded != cookie:
                print(f"[EH4-COOKIE] GS mismatch: got=0x{gs_decoded:x} expected=0x{cookie:x}")
                return False
        eh_slot    = (frame_pointer + eh_off)  & 0xFFFFFFFF
        eh_xor_addr = (frame_pointer + eh_xoff) & 0xFFFFFFFF
        eh_val     = rd_u32(eh_slot)
        eh_decoded = (eh_val ^ eh_xor_addr) & 0xFFFFFFFF
        if eh_decoded != cookie:
            return False
        return True
    except Exception as e:
        print(f"[EH4-COOKIE] validation error: {e}")
        return False


# ════════════════════════════════════════════════════════════════════════════
# RtlUnwind / __finally helpers  (x86 only)
# ════════════════════════════════════════════════════════════════════════════

def collectFinallys(uc, em, frame: int, start_level: int, stop_level: int):
    try:
        reg = readExceptionRegistration(uc, frame, em.arch)
    except Exception as e:
        print(f"[UNWIND] cannot read frame 0x{frame:x}: {e}")
        return []
    is_eh4 = isExceptHandler4(uc, reg.Handler, frame=frame, em=em)
    is_eh3 = (not is_eh4) and isExceptHandler3(uc, reg.Handler, frame=frame, em=em)
    if not (is_eh3 or is_eh4):
        return []
    try:
        raw_scope = int.from_bytes(bytes(uc.mem_read(frame + 0x08, 4)), 'little')
    except Exception as e:
        print(f"[UNWIND] cannot read scope ptr @ 0x{frame+8:x}: {e}")
        return []
    if is_eh4:
        cookie     = getSecurityCookie(uc, em)
        scope_base = decodeScopePtr(raw_scope, cookie) + 0x10
        topmost    = EH4_TOPMOST_TRY_LEVEL
    else:
        scope_base = raw_scope
        topmost    = EH3_TOPMOST_TRY_LEVEL
    saved_ebp = frame + 0x10
    stop_norm = stop_level & 0xFFFFFFFF
    level     = start_level & 0xFFFFFFFF
    finallys  = []
    visited   = set()
    while level != topmost and level != stop_norm:
        if level in visited:
            print(f"[UNWIND] cycle at level {level} in frame 0x{frame:x}")
            break
        visited.add(level)
        try:
            entry = readScopeEntry(uc, scope_base, level)
        except Exception as e:
            print(f"[UNWIND] cannot read scope entry @ level {level}: {e}")
            break
        if entry.FilterFunc == 0 and entry.HandlerFunc != 0:
            tag = 'EH4' if is_eh4 else 'EH3'
            print(f"[UNWIND] [{tag}] __finally @ 0x{entry.HandlerFunc:x}  "
                  f"frame=0x{frame:x}  level={level}")
            finallys.append((saved_ebp, entry.HandlerFunc))
        level = entry.EnclosingLevel & 0xFFFFFFFF
    return finallys


def rtlUnwindChain(uc, em, target_frame: int, p_exc_record: int,
                   return_value: int, hook_esp: int, target_ip: int = 0):
    if em.arch == 64:
        return rtlUnwindChain64(uc, em, target_frame, p_exc_record,
                                return_value, hook_esp, target_ip)
    from beast.beast.DLLs.emu_helpers.structures import getSEHChainHead, setSEHChainHead
    print(f"[UNWIND] rtlUnwindChain: target=0x{target_frame:x}  "
          f"p_exc_record=0x{p_exc_record:x}  return_value=0x{return_value:x}")
    pushed_synthetic = False
    if not exceptionStack:
        exceptionStack.append(ExceptionDispatch(
            p_record  = p_exc_record,
            saved_esp = uc.reg_read(UC_X86_REG_ESP),
        ))
        pushed_synthetic = True
    info = exceptionStack[-1]
    unwind_queue = []
    frame = getSEHChainHead(uc, em.arch)
    while frame not in (SEH_CHAIN_END_32, 0):
        if target_frame != 0 and frame == target_frame:
            break
        try:
            reg = readExceptionRegistration(uc, frame, em.arch)
        except Exception as e:
            print(f"[UNWIND] could not read frame 0x{frame:x}: {e}")
            break
        is_eh4 = isExceptHandler4(uc, reg.Handler, frame=frame, em=em)
        is_eh3 = (not is_eh4) and isExceptHandler3(uc, reg.Handler, frame=frame, em=em)
        if is_eh3 or is_eh4:
            try:
                current_level = int.from_bytes(bytes(uc.mem_read(frame + 0x0C, 4)), 'little')
            except Exception:
                current_level = 0xFFFFFFFF
            topmost = EH4_TOPMOST_TRY_LEVEL if is_eh4 else EH3_TOPMOST_TRY_LEVEL
            unwind_queue.extend(collectFinallys(uc, em, frame, current_level, topmost))
        else:
            if p_exc_record:
                try:
                    rec = readExceptionRecord(uc, p_exc_record, em.arch)
                    rec.ExceptionFlags |= EXCEPTION_UNWINDING
                    uc.mem_write(p_exc_record, bytes(rec))
                except Exception as e:
                    print(f"[UNWIND] could not flag unwinding on record: {e}")
                callSEHHandler(uc, em, reg.Handler)
        frame = reg.Next
    print(f"[UNWIND] {len(unwind_queue)} __finally block(s) queued")
    new_head = SEH_CHAIN_END_32 if target_frame == 0 else target_frame
    setSEHChainHead(uc, em.arch, new_head)
    print(f"[UNWIND] fs:[0] → 0x{new_head:x}")
    if not unwind_queue:
        uc.reg_write(UC_X86_REG_EAX, return_value & 0xFFFFFFFF)
        ret_eip = int.from_bytes(bytes(uc.mem_read(hook_esp, 4)), 'little')
        new_esp = hook_esp + 4 + 16
        if target_ip != 0:
            ret_eip = target_ip
        uc.reg_write(UC_X86_REG_EIP, ret_eip)
        uc.reg_write(UC_X86_REG_ESP, new_esp)
        print(f"[UNWIND] complete (no finally blocks), EAX=0x{return_value:x}, "
              f"resuming at 0x{ret_eip:x} ESP=0x{new_esp:x}")
        if pushed_synthetic:
            exceptionStack.pop()
        return
    real_ret = int.from_bytes(bytes(uc.mem_read(hook_esp, 4)), 'little')
    new_esp_after_finallys = hook_esp + 4 + 16
    info.queue        = unwind_queue
    info.ret_eax      = return_value & 0xFFFFFFFF
    info.real_ret     = real_ret if target_ip == 0 else target_ip
    info.real_esp     = new_esp_after_finallys
    info.continuation = None
    unwindExecuteNext(uc, em)


def unwindExecuteNext(uc, em):
    from unicorn.x86_const import UC_X86_REG_EBP
    info = exceptionStack[-1]
    if not info.queue:
        cont = info.continuation
        if cont is not None:
            print(f"[UNWIND] queue drained, firing continuation")
            info.continuation = None
            info.queue        = []
            info.in_finally   = False
            cont(uc, em)
            return
        print(f"[UNWIND] queue drained, resuming at 0x{info.real_ret:x}  EAX=0x{info.ret_eax:x}")
        if info.real_esp:
            uc.reg_write(UC_X86_REG_ESP, info.real_esp)
        uc.reg_write(UC_X86_REG_EAX, info.ret_eax)
        uc.reg_write(UC_X86_REG_EIP, info.real_ret)
        info.real_esp   = 0
        info.queue      = []
        info.real_ret   = 0
        info.ret_eax    = 0
        info.in_finally = False
        exceptionStack.pop()
        return
    saved_ebp, finally_addr = info.queue.pop(0)
    print(f"[UNWIND] executing __finally @ 0x{finally_addr:x}  ebp=0x{saved_ebp:x}  "
          f"remaining={len(info.queue)}")
    esp = uc.reg_read(UC_X86_REG_ESP)
    esp -= 4
    uc.mem_write(esp, UNWIND_RETURN_ADDR.to_bytes(4, 'little'))
    uc.reg_write(UC_X86_REG_ESP, esp)
    uc.reg_write(UC_X86_REG_EBP, saved_ebp)
    uc.reg_write(UC_X86_REG_EIP, finally_addr)
    info.in_finally = True


def continueUnwind(uc, em):
    exceptionStack[-1].in_finally = False
    unwindExecuteNext(uc, em)


# ════════════════════════════════════════════════════════════════════════════
# x86 SEH handler helpers  (unchanged)
# ════════════════════════════════════════════════════════════════════════════

def callSEHHandler(uc, em, handler: int):
    esp  = uc.reg_read(UC_X86_REG_ESP)
    info = exceptionStack[-1]
    def push(val):
        nonlocal esp
        esp -= 4
        uc.mem_write(esp, val.to_bytes(4, 'little'))
    push(0)
    push(info.p_context)
    push(info.frame)
    push(info.p_record)
    push(SEH_RETURN_ADDR)
    uc.reg_write(UC_X86_REG_ESP, esp)
    uc.reg_write(UC_X86_REG_EIP, handler)
    uc.reg_write(UC_X86_REG_EBX, 0xFFFFFFFF)
    print(f"[SEH] → handler 0x{handler:x}  esp=0x{esp:x}")


def dispatchUnhandled(uc, em) -> bool:
    global outFile
    is64 = (em.arch == 64)
    if em.unhandled_exception_filter == 0:
        outFile.write("[SEH] no UnhandledExceptionFilter registered - stopping")
        print("[SEH] no UnhandledExceptionFilter registered - stopping")
        if exceptionStack:
            exceptionStack.pop()
        uc.emu_stop()
        return False
    info = exceptionStack[-1]
    print(f"[SEH] → UnhandledExceptionFilter at 0x{em.unhandled_exception_filter:x}")
    info.in_unhandled_filter = True

    if is64:
        # x64: fastcall — EXCEPTION_POINTERS* in RCX, shadow space + return sentinel
        rsp = info.saved_esp
        rsp -= 8;  uc.mem_write(rsp, SEH_RETURN_ADDR_64.to_bytes(8, 'little'))
        rsp -= 32  # shadow space
        uc.reg_write(UC_X86_REG_RSP, rsp)
        uc.reg_write(UC_X86_REG_RCX, info.p_ptrs)
        uc.reg_write(UC_X86_REG_RIP, em.unhandled_exception_filter)
    else:
        esp = info.saved_esp
        def push(val):
            nonlocal esp
            esp -= 4
            uc.mem_write(esp, val.to_bytes(4, 'little'))
        push(info.p_ptrs)
        push(SEH_RETURN_ADDR)
        uc.reg_write(UC_X86_REG_ESP, esp)
        uc.reg_write(UC_X86_REG_EIP, em.unhandled_exception_filter)
    return True


def handleEH3(uc, em, frame: int):
    try:
        print(f"[EH3] handleEH3 entered  frame=0x{frame:x}")
        scope_ptr = int.from_bytes(bytes(uc.mem_read(frame + 0x08, 4)), 'little')
        try_level = int.from_bytes(bytes(uc.mem_read(frame + 0x0C, 4)), 'little')
        saved_ebp = frame + 0x10
        if try_level == EH3_TOPMOST_TRY_LEVEL or scope_ptr == 0:
            eh3EmitContinue(uc)
            return
        info = exceptionStack[-1]
        info.scope_ptr       = scope_ptr
        info.saved_ebp       = saved_ebp
        info.try_level       = try_level
        info.entry_try_level = try_level
        info.in_filter       = False
        eh3TryScope(uc, em)
    except Exception as e:
        print(f"[EH3] handleEH3 EXCEPTION: {e}")
        print(traceback.format_exc())


def eh3TryScope(uc, em):
    visited = set()
    info    = exceptionStack[-1]
    print(f"[EH3] eh3TryScope entered  scope_ptr=0x{info.scope_ptr:x}  "
          f"try_level={info.try_level}  entry_try_level={info.entry_try_level}")
    while True:
        level = info.try_level
        if level == EH3_TOPMOST_TRY_LEVEL:
            eh3EmitContinue(uc)
            return
        if level in visited:
            eh3EmitContinue(uc)
            return
        visited.add(level)
        entry = readScopeEntry(uc, info.scope_ptr, level)
        print("FilterFunc: ", entry.FilterFunc)
        if entry.FilterFunc == 0:
            info.try_level = entry.EnclosingLevel & 0xFFFFFFFF
            continue
        saved_ebp = info.saved_ebp
        slot_addr = (saved_ebp - 0x14) & 0xFFFFFFFF
        try:
            uc.mem_write(slot_addr, info.p_ptrs.to_bytes(4, 'little'))
        except Exception as e:
            print(f"[EH3] WARNING: could not write p_ptrs slot: {e}")
        esp = uc.reg_read(UC_X86_REG_ESP)
        esp -= 4
        uc.mem_write(esp, SEH_RETURN_ADDR.to_bytes(4, 'little'))
        uc.reg_write(UC_X86_REG_ESP, esp)
        print(f"[EH3 FILTER] dispatching FilterFunc=0x{entry.FilterFunc:x}  "
              f"HandlerFunc=0x{entry.HandlerFunc:x}  level={level}")
        from unicorn.x86_const import UC_X86_REG_EBP
        uc.reg_write(UC_X86_REG_EBP, saved_ebp)
        uc.reg_write(UC_X86_REG_EIP, entry.FilterFunc)
        info.redirect_eip = entry.FilterFunc
        info.in_filter    = True
        return


def eh3FilterReturned(uc, em):
    info          = exceptionStack[-1]
    info.in_filter = False
    filter_result  = C.c_int32(uc.reg_read(UC_X86_REG_EAX)).value
    level          = info.try_level
    entry          = readScopeEntry(uc, info.scope_ptr, level)
    print(f"[EH3] eh3FilterReturned  EAX=0x{uc.reg_read(UC_X86_REG_EAX):x}  try_level={info.try_level}")
    if filter_result > 0:
        eh3AcceptHandler(uc, em, entry)
    elif filter_result == 0:
        info.try_level = entry.EnclosingLevel & 0xFFFFFFFF
        eh3TryScope(uc, em)
    else:
        ctx = readContext(uc, info.p_context, em.arch)
        uc.mem_write(info.p_context, bytes(ctx))
        print(f"[EH3] handing off to VCH dispatch")
        rec = readExceptionRecord(uc, info.p_record, em.arch)
        if rec.ExceptionFlags & 0x1:
            prev_pc   = info.prev_pc
            saved_esp = info.saved_esp
            parent    = info.p_record
            exceptionStack.pop()
            raiseNoncontinuable(uc, em, prev_pc, saved_esp, parent)
            return
        dispatched = dispatchVCH(uc, em)
        if not dispatched:
            exceptionStack.pop()
            restoreContext(uc, ctx, em.arch)
            print(f"[EH3] context restored — resuming execution")


def eh3AcceptHandler(uc, em, entry):
    info            = exceptionStack[-1]
    frame           = info.frame
    saved_ebp       = info.saved_ebp
    handler_addr    = entry.HandlerFunc
    enclosing_level = entry.EnclosingLevel & 0xFFFFFFFF
    entry_level     = info.entry_try_level
    print(f"[EH3] accept @ 0x{handler_addr:x}  frame=0x{frame:x}  "
          f"entry_level={entry_level} -> enclosing={enclosing_level}")
    unwind_queue = []
    f = getSEHChainHead(uc, em.arch)
    while f not in (SEH_CHAIN_END_32, 0) and f != frame:
        try:
            reg_f = readExceptionRegistration(uc, f, em.arch)
        except Exception as e:
            print(f"[EH3] unwind walk: cannot read frame 0x{f:x}: {e}")
            break
        is_eh4_f = isExceptHandler4(uc, reg_f.Handler, frame=f, em=em)
        is_eh3_f = (not is_eh4_f) and isExceptHandler3(uc, reg_f.Handler, frame=f, em=em)
        if is_eh3_f or is_eh4_f:
            try:
                lvl = int.from_bytes(bytes(uc.mem_read(f + 0x0C, 4)), 'little')
            except Exception:
                lvl = 0xFFFFFFFF
            topmost = EH4_TOPMOST_TRY_LEVEL if is_eh4_f else EH3_TOPMOST_TRY_LEVEL
            unwind_queue.extend(collectFinallys(uc, em, f, lvl, topmost))
        f = reg_f.Next
    unwind_queue.extend(collectFinallys(uc, em, frame, entry_level, enclosing_level))
    setSEHChainHead(uc, em.arch, frame)
    print(f"[EH3] fs:[0] → 0x{frame:x}")

    def jumpToExcept(uc, em):
        ebp_minus_18 = (saved_ebp - 0x18) & 0xFFFFFFFF
        try:
            stored_esp = int.from_bytes(bytes(uc.mem_read(ebp_minus_18, 4)), 'little')
        except Exception:
            stored_esp = frame + 0x18
        if stored_esp <= frame:
            print(f"[EH3 jump] WARNING: stored_esp 0x{stored_esp:x} <= frame 0x{frame:x} "
                  f"— clamping")
            stored_esp = frame + 0x10
        uc.mem_write(frame + 0x0C, enclosing_level.to_bytes(4, 'little'))
        uc.reg_write(UC_X86_REG_EBP, saved_ebp)
        uc.reg_write(UC_X86_REG_ESP, stored_esp)
        uc.reg_write(UC_X86_REG_EIP, handler_addr)
        from .sharemu import resetStackCleanup
        resetStackCleanup()
        print(f"[EH3 jump] → handler 0x{handler_addr:x}  ESP=0x{stored_esp:x}  "
              f"EBP=0x{saved_ebp:x}  TryLevel now={enclosing_level}")
        exceptionStack.pop()

    if not unwind_queue:
        jumpToExcept(uc, em)
        return
    info.queue        = unwind_queue
    info.continuation = jumpToExcept
    info.real_ret     = 0
    info.ret_eax      = 0
    print(f"[EH3] queued {len(unwind_queue)} __finally block(s) before handler")
    unwindExecuteNext(uc, em)


def eh3EmitContinue(uc):
    uc.reg_write(UC_X86_REG_EAX, DISP_CONTINUE_SEARCH)
    esp = uc.reg_read(UC_X86_REG_ESP)
    esp -= 4
    uc.mem_write(esp, SEH_RETURN_ADDR.to_bytes(4, 'little'))
    uc.reg_write(UC_X86_REG_ESP, esp)
    uc.reg_write(UC_X86_REG_EIP, SEH_RETURN_ADDR)


def handleEH4(uc, em, frame: int):
    try:
        raw_scope_ptr = int.from_bytes(bytes(uc.mem_read(frame + 0x08, 4)), 'little')
        try_level     = int.from_bytes(bytes(uc.mem_read(frame + 0x0C, 4)), 'little')
        saved_ebp     = frame + 0x10
        info          = exceptionStack[-1]
        cookie        = getSecurityCookie(uc, em)
        scope_ptr     = decodeScopePtr(raw_scope_ptr, cookie)
        scope_entries_base = scope_ptr + 0x10
        if try_level == EH4_TOPMOST_TRY_LEVEL or scope_ptr == 0:
            print("[EH4] TryLevel == -1 or no scope table → CONTINUE_SEARCH")
            eh4EmitContinue(uc)
            return
        scope_header = scope_ptr
        if not eh4ValidateCookies(uc, em, scope_header, saved_ebp):
            print("[EH4] cookie validation failed at entry → CONTINUE_SEARCH")
            eh4EmitContinue(uc)
            return
        info.frame         = frame
        info.scope_ptr     = scope_entries_base
        info.scope_header  = scope_header
        info.saved_ebp     = saved_ebp
        info.try_level     = try_level
        info.entry_try_level = try_level
        info.in_filter     = False
        eh4TryScope(uc, em)
    except Exception as e:
        print(f"[EH4] handleEH4 EXCEPTION: {e}")
        print(traceback.format_exc())


def eh4TryScope(uc, em):
    visited = set()
    info    = exceptionStack[-1]
    print("[EH4] Entered Eh4TryScope")
    while True:
        level = info.try_level
        if level == EH4_TOPMOST_TRY_LEVEL:
            eh4EmitContinue(uc)
            return
        if level in visited:
            eh4EmitContinue(uc)
            return
        visited.add(level)
        entry = readScopeEntry(uc, info.scope_ptr, level)
        print("[EH4] Filter Function: ", entry.FilterFunc)
        print("[EH4] Try Level: ", info.try_level)
        print("[EH4] Enclosing Level: ", entry.EnclosingLevel)
        if entry.FilterFunc == 0:
            info.try_level = entry.EnclosingLevel & 0xFFFFFFFF
            continue
        saved_ebp = info.saved_ebp
        slot_addr = (saved_ebp - 0x14) & 0xFFFFFFFF
        try:
            uc.mem_write(slot_addr, info.p_ptrs.to_bytes(4, 'little'))
        except Exception as e:
            print(f"[EH4] WARNING: could not write p_ptrs slot: {e}")
        esp = uc.reg_read(UC_X86_REG_ESP)
        esp -= 4
        uc.mem_write(esp, SEH_RETURN_ADDR.to_bytes(4, 'little'))
        uc.reg_write(UC_X86_REG_ESP, esp)
        from unicorn.x86_const import UC_X86_REG_EBP
        uc.reg_write(UC_X86_REG_EBP, saved_ebp)
        uc.reg_write(UC_X86_REG_EIP, entry.FilterFunc)
        info.redirect_eip = entry.FilterFunc
        info.in_filter    = True
        return


def eh4AcceptHandler(uc, em, entry):
    info            = exceptionStack[-1]
    frame           = info.frame
    saved_ebp       = info.saved_ebp
    handler_addr    = entry.HandlerFunc
    enclosing_level = entry.EnclosingLevel & 0xFFFFFFFF
    entry_level     = info.entry_try_level
    scope_header    = info.scope_header
    if not eh4ValidateCookies(uc, em, scope_header, saved_ebp):
        print("[EH4] cookie validation failed in accept_handler → CONTINUE_SEARCH")
        eh4EmitContinue(uc)
        return
    ebp_minus_18 = (saved_ebp - 0x18) & 0xFFFFFFFF
    stored_esp   = int.from_bytes(bytes(uc.mem_read(ebp_minus_18, 4)), 'little')
    print(f"[EH4] accept @ 0x{handler_addr:x}  frame=0x{frame:x}  "
          f"entry_level={entry_level} -> enclosing={enclosing_level}  "
          f"stored_esp=0x{stored_esp:x}")
    unwind_queue = []
    f = getSEHChainHead(uc, em.arch)
    while f not in (SEH_CHAIN_END_32, 0) and f != frame:
        try:
            reg_f = readExceptionRegistration(uc, f, em.arch)
        except Exception as e:
            print(f"[EH4] unwind walk: cannot read frame 0x{f:x}: {e}")
            break
        is_eh4_f = isExceptHandler4(uc, reg_f.Handler, frame=f, em=em)
        is_eh3_f = (not is_eh4_f) and isExceptHandler3(uc, reg_f.Handler, frame=f, em=em)
        if is_eh3_f or is_eh4_f:
            try:
                lvl = int.from_bytes(bytes(uc.mem_read(f + 0x0C, 4)), 'little')
            except Exception:
                lvl = 0xFFFFFFFF
            topmost = EH4_TOPMOST_TRY_LEVEL if is_eh4_f else EH3_TOPMOST_TRY_LEVEL
            unwind_queue.extend(collectFinallys(uc, em, f, lvl, topmost))
        f = reg_f.Next
    unwind_queue.extend(collectFinallys(uc, em, frame, entry_level, enclosing_level))
    setSEHChainHead(uc, em.arch, frame)
    print(f"[EH4] fs:[0] → 0x{frame:x}")

    def jumpToExcept(uc, em):
        uc.mem_write(frame + 0x0C, enclosing_level.to_bytes(4, 'little'))
        uc.reg_write(UC_X86_REG_EBP, saved_ebp)
        uc.reg_write(UC_X86_REG_ESP, stored_esp)
        uc.reg_write(UC_X86_REG_EIP, handler_addr)
        from .sharemu import resetStackCleanup
        resetStackCleanup()
        exceptionStack.pop()
        print(f"[EH4] entered __except body @ 0x{handler_addr:x}")

    if not unwind_queue:
        jumpToExcept(uc, em)
        return
    info.queue        = unwind_queue
    info.continuation = jumpToExcept
    info.real_ret     = 0
    info.ret_eax      = 0
    print(f"[EH4] queued {len(unwind_queue)} __finally block(s) before handler")
    unwindExecuteNext(uc, em)


def eh4FilterReturned(uc, em):
    info           = exceptionStack[-1]
    info.in_filter = False
    filter_result  = C.c_int32(uc.reg_read(UC_X86_REG_EAX)).value
    level          = info.try_level
    entry          = readScopeEntry(uc, info.scope_ptr, level)
    if filter_result > 0:
        eh4AcceptHandler(uc, em, entry)
    elif filter_result == 0:
        info.try_level = entry.EnclosingLevel & 0xFFFFFFFF
        eh4TryScope(uc, em)
    else:
        ctx = readContext(uc, info.p_context, em.arch)
        uc.mem_write(info.p_context, bytes(ctx))
        rec = readExceptionRecord(uc, info.p_record, em.arch)
        if rec.ExceptionFlags & 0x1:
            prev_pc   = info.prev_pc
            saved_esp = info.saved_esp
            parent    = info.p_record
            exceptionStack.pop()
            raiseNoncontinuable(uc, em, prev_pc, saved_esp, parent)
            return
        print(f"[EH4] handing off to VCH dispatch")
        dispatched = dispatchVCH(uc, em)
        if not dispatched:
            exceptionStack.pop()
            restoreContext(uc, ctx, em.arch)
            print(f"[EH4] context restored — resuming execution")


def eh4EmitContinue(uc):
    uc.reg_write(UC_X86_REG_EAX, DISP_CONTINUE_SEARCH)
    esp = uc.reg_read(UC_X86_REG_ESP)
    esp -= 4
    uc.mem_write(esp, SEH_RETURN_ADDR.to_bytes(4, 'little'))
    uc.reg_write(UC_X86_REG_ESP, esp)
    uc.reg_write(UC_X86_REG_EIP, SEH_RETURN_ADDR)


# ════════════════════════════════════════════════════════════════════════════
# interrupt hook
# ════════════════════════════════════════════════════════════════════════════

def hook_interrupt(uc, intnum, user_data):
    """UC_HOOK_INTR callback — handles hardware faults and software interrupts."""
    global outFile
    em  = user_data
    is64 = (em.arch == 64)
    eip = uc.reg_read(UC_X86_REG_RIP if is64 else UC_X86_REG_EIP)
    print(f"[SEH] hook_interrupt: intnum=0x{intnum:x}  "
          f"{'RIP' if is64 else 'EIP'}=0x{eip:x}")

    if intnum == 0:       # #DE divide by zero
        dispatchVEH(uc, em, except_code=STATUS_INTEGER_DIVIDE_BY_ZERO,
                    except_address=eip)

    elif intnum == 1:     # #DB single step / debug
        eflags = uc.reg_read(UC_X86_REG_EFLAGS)
        eflags &= ~0x100
        uc.reg_write(UC_X86_REG_EFLAGS, eflags)
        dispatchVEH(uc, em, except_code=STATUS_SINGLE_STEP,
                    except_address=eip)

    elif intnum == 3:     # #BP breakpoint (INT3 / 0xCC)
        dispatchVEH(uc, em, except_code=STATUS_BREAKPOINT,
                    except_address=eip - 1,
                    resume_eip=eip - 1)

    elif intnum == 4:     # #OF overflow (INTO)
        dispatchVEH(uc, em, except_code=STATUS_INTEGER_OVERFLOW,
                    except_address=eip)

    elif intnum == 5:     # #BR bound range exceeded (BOUND)
        dispatchVEH(uc, em, except_code=STATUS_ARRAY_BOUNDS_EXCEEDED,
                    except_address=eip)

    elif intnum == 6:     # #UD invalid opcode (UD2 etc.)
        dispatchVEH(uc, em, except_code=STATUS_ILLEGAL_INSTRUCTION,
                    except_address=eip)

    elif intnum == 13:    # #GP general protection — privileged instruction
        dispatchVEH(uc, em, except_code=STATUS_PRIVILEGED_INSTRUCTION,
                    except_address=eip)

    elif intnum == 14:    # #PF page fault — see UC_HOOK_MEM_INVALID for full AV info
        dispatchVEH(uc, em, except_code=STATUS_ACCESS_VIOLATION,
                    except_address=eip,
                    exception_information=[0, 0])

    elif intnum == 16:    # #MF x87 FPU fault
        dispatchVEH(uc, em, except_code=STATUS_FLOAT_INVALID_OPERATION,
                    except_address=eip)

    elif intnum == 17:    # #AC alignment check
        dispatchVEH(uc, em, except_code=STATUS_DATATYPE_MISALIGNMENT,
                    except_address=eip)

    elif intnum == 19:    # #XM/#XF SSE fault
        dispatchVEH(uc, em, except_code=STATUS_FLOAT_INVALID_OPERATION,
                    except_address=eip)

    elif intnum == 0x2c:  # RaiseException fast path (some Windows versions)
        dispatchVEH(uc, em, except_code=STATUS_BREAKPOINT,
                    except_address=eip)

    elif intnum == 0x2d:  # INT 2D debug breakpoint
        eax = uc.reg_read(UC_X86_REG_EAX)
        exc_addr = eip
        resume   = eip + 1
        if eax in (1, 3, 4, 5):
            exc_addr += 1
        dispatchVEH(uc, em, except_code=STATUS_BREAKPOINT,
                    except_address=exc_addr, resume_eip=resume)

    elif intnum == 0x29:  # __fastfail
        ecx = uc.reg_read(UC_X86_REG_ECX)
        print(f"[FASTFAIL] code=0x{ecx:x} at {'RIP' if is64 else 'EIP'}=0x{eip:x} — terminating")
        outFile.write(f"[FASTFAIL] code=0x{ecx:x} at EIP=0x{eip:x} — terminating")
        uc.emu_stop()

    else:
        print(f"[SEH] unhandled interrupt: 0x{intnum:x}")


# ════════════════════════════════════════════════════════════════════════════
# misc helpers
# ════════════════════════════════════════════════════════════════════════════

def raiseNoncontinuable(uc, em, prev_pc, saved_esp, parent=0):
    em.esp_override = saved_esp
    dispatchVEH(uc, em,
                except_code    = STATUS_NONCONTINUABLE_EXCEPTION,
                except_flags   = 0x10,
                except_address = prev_pc,
                parent_record  = parent)


def readableMemory(uc, addr: int, size: int):
    try:
        uc.mem_read(addr, size)
        return True
    except Exception:
        return False


def exceptionAlloc(uc, size: int) -> int:
    try:
        from beast.beast.DLLs.emu_helpers.sim_values import emuSimVals
        PAGE_SIZE   = 0x1000
        mapped_size = (size + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1)
        address     = emuSimVals.availMem
        uc.mem_map(address, mapped_size)
        emuSimVals.availMem += mapped_size
        return address
    except Exception as e:
        print(f"[SEH] exceptionAlloc failed for size {size}: {e}")
        return 0


def initSEH(mu):
    for addr, label in ((SEH_RETURN_ADDR,    'SEH sentinel'),
                        (UNWIND_RETURN_ADDR, 'unwind sentinel'),
                        (VEH_RETURN_ADDR,    'VEH sentinel'),
                        (VCH_RETURN_ADDR,    'VCH sentinel')):
        try:
            mu.mem_read(addr, 1)
        except Exception:
            try:
                mu.mem_write(addr, b'\xC3')
            except Exception as e:
                print(f"[SEH] failed to initialize {label}: {e}")

    # x64 sentinels
    for addr, label in ((SEH_RETURN_ADDR_64,    'SEH sentinel (x64)'),
                        (UNWIND_RETURN_ADDR_64, 'unwind sentinel (x64)'),
                        (VEH_RETURN_ADDR_64,    'VEH sentinel (x64)'),
                        (VCH_RETURN_ADDR_64,    'VCH sentinel (x64)')):
        try:
            mu.mem_read(addr, 1)
        except Exception:
            try:
                mu.mem_write(addr, b'\xC3')
            except Exception as e:
                print(f"[SEH] failed to initialize {label}: {e}")

    # dispatcher marker stub: mov eax,1 ; ret 16  (ExceptionContinueSearch, x86 stdcall)
    try:
        mu.mem_write(SEH_DISPATCHER_MARKER_HANDLER,
                     b'\xB8\x01\x00\x00\x00\xC2\x10\x00')
    except Exception as e:
        print(f"[SEH] failed to initialize dispatcher marker stub: {e}")


def pushDispatcherMarker(uc, em, info, frame: int = None):
    if em.arch != 32:
        return
    if frame is None:
        frame = getSEHChainHead(uc, em.arch)
    if frame == SEH_DISPATCHER_MARKER_FRAME:
        info.dispatcher_marker_active = False
        return
    try:
        uc.mem_write(SEH_DISPATCHER_MARKER_FRAME,
                     frame.to_bytes(4, 'little'))
        uc.mem_write(SEH_DISPATCHER_MARKER_FRAME + 4,
                     SEH_DISPATCHER_MARKER_HANDLER.to_bytes(4, 'little'))
        setSEHChainHead(uc, em.arch, SEH_DISPATCHER_MARKER_FRAME)
    except Exception as e:
        print(f"[SEH] _pushDispatcherMarker write failed: {e}")
        info.dispatcher_marker_active = False
        return
    info.dispatcher_marker_active    = True
    info.dispatcher_marker_saved_fs0 = frame
    print(f"[SEH] marker pushed  shadows frame=0x{frame:x}")


def popDispatcherMarker(uc, em, info):
    if not getattr(info, 'dispatcher_marker_active', False):
        return
    saved = info.dispatcher_marker_saved_fs0
    try:
        setSEHChainHead(uc, em.arch, saved)
    except Exception as e:
        print(f"[SEH] _popDispatcherMarker failed: {e}")
        return
    info.dispatcher_marker_active    = False
    info.dispatcher_marker_saved_fs0 = 0
    print(f"[SEH] marker popped  fs:[0] restored to 0x{saved:x}")


# ════════════════════════════════════════════════════════════════════════════
# SafeSEH / SEHOP  (x86 only)
# ════════════════════════════════════════════════════════════════════════════

def validateSafeSEH(uc, em, handler_va: int):
    from .peInfo import maps, peDict
    if handler_va == SEH_DISPATCHER_MARKER_HANDLER:
        return True, f"0x{handler_va:x} is an emulator sentinel"
    owner = maps.containsAddr(handler_va)
    if not owner:
        return False, f"handler 0x{handler_va:x} not in any loaded module"
    name = owner.get("name", "")
    info = peDict.get(name) or peDict.get(name.lower())
    if not info:
        return False, f"handler 0x{handler_va:x} in unknown module '{name}'"
    if getattr(info, "no_seh", False):
        return False, f"handler in '{name}' which has NO_SEH flag"
    if not getattr(info, "safeseh_enabled", False):
        return True, f"image '{name}' opts out of SafeSEH"
    em_base = int(getattr(info, "emBase", 0) or 0)
    if not em_base:
        return True, f"image '{name}' has no emBase — cannot validate"
    handler_rva = handler_va - em_base
    table = info.safeseh_table or set()
    if handler_rva in table:
        return True, f"handler RVA 0x{handler_rva:x} in SafeSEH table of '{name}'"
    return False, f"handler RVA 0x{handler_rva:x} not in SafeSEH table of '{name}'"


def resolveSEHOPSentinel(uc, em):
    try:
        from .peInfo import findApi
        entry = findApi('FinalExceptionHandler')
        if entry and entry.get('va'):
            va = int(entry['va'])
            print(f"[SEHOP] using exported FinalExceptionHandler @ 0x{va:x}")
            return va
    except Exception:
        pass
    print(f"[SEHOP] using synthetic sentinel 0x{SEHOP_SENTINEL_DEFAULT:x}")
    return SEHOP_SENTINEL_DEFAULT


def installSEHTerminator(uc, em, stack_top: int):
    sentinel = resolveSEHOPSentinel(uc, em)
    em.sehop_sentinel = sentinel
    FINAL_HANDLER_BYTES = b'\xB8\x01\x00\x00\x00\xC2\x10\x00'
    try:
        uc.mem_read(sentinel, 1)
    except Exception:
        pass
    try:
        uc.mem_write(sentinel, FINAL_HANDLER_BYTES)
    except Exception as e:
        print(f"[SEHOP] could not write synthetic FinalExceptionHandler at 0x{sentinel:x}: {e}")
    terminator_addr = (stack_top - 8) & 0xFFFFFFFF
    uc.mem_write(terminator_addr,     SEH_CHAIN_END_32.to_bytes(4, 'little'))
    uc.mem_write(terminator_addr + 4, sentinel.to_bytes(4, 'little'))
    setSEHChainHead(uc, em.arch, terminator_addr)
    em.sehop_terminator = terminator_addr
    print(f"[SEHOP] terminator installed at 0x{terminator_addr:x}, "
          f"sentinel=0x{sentinel:x}")


def validateSEHChain(uc, em):
    if em.arch != 32:
        return True, "SEHOP not applicable on 64-bit"
    head = getSEHChainHead(uc, em.arch)
    if head in (SEH_CHAIN_END_32, 0):
        return True, "empty chain (no SEH installed)"
    sentinel     = getattr(em, "sehop_sentinel", SEHOP_SENTINEL_DEFAULT)
    stack_top    = getattr(em, "stack_top", None)
    stack_bottom = getattr(em, "stack_bottom", None)
    visited = set()
    frame   = head
    hops    = 0
    max_hops = 256
    while hops < max_hops:
        hops += 1
        if frame in (SEH_CHAIN_END_32, 0):
            return False, (f"chain ended at marker without reaching sentinel "
                           f"(reached after {hops-1} frame(s))")
        if frame in visited:
            return False, f"chain cycle detected at frame 0x{frame:x}"
        visited.add(frame)
        if frame != SEH_DISPATCHER_MARKER_FRAME:
            if stack_top is not None and stack_bottom is not None:
                if not (stack_bottom <= frame < stack_top):
                    return False, (f"frame 0x{frame:x} not on stack "
                                   f"[0x{stack_bottom:x}, 0x{stack_top:x})")
        try:
            reg = readExceptionRegistration(uc, frame, em.arch)
        except Exception as e:
            return False, f"cannot read frame 0x{frame:x}: {e}"
        if reg.Handler == sentinel:
            if reg.Next not in (SEH_CHAIN_END_32, 0):
                return False, (f"terminator at 0x{frame:x} has non-end "
                               f"Next=0x{reg.Next:x}")
            return True, f"chain valid ({hops} frame(s), terminator at 0x{frame:x})"
        if reg.Next not in (SEH_CHAIN_END_32, 0):
            if reg.Next <= frame:
                return False, (f"frame 0x{frame:x} Next=0x{reg.Next:x} does "
                               f"not grow toward stack top")
        frame = reg.Next
    return False, f"chain walk exceeded {max_hops} hops"