import ctypes as C
import traceback
from unicorn import Uc, UcError
from unicorn.x86_const import UC_X86_REG_EIP, UC_X86_REG_EBP,UC_X86_REG_ESP, UC_X86_REG_EBX, \
                               UC_X86_REG_EAX, UC_X86_REG_ECX, UC_X86_REG_EFLAGS
from beast.beast.DLLs.emu_helpers.structures import (
    EXCEPTION_RECORD, EXCEPTION_REGISTRATION, EXCEPTION_POINTERS, CONTEXT,
    writeExceptionRecord, readExceptionRecord,
    writeExceptionRegistration, readExceptionRegistration,
    writeExceptionPointers, readExceptionPointers,
    writeContext, readContext,
    snapshotContext, restoreContext,
    getSEHChainHead, setSEHChainHead, dumpSEHChain, SCOPETABLE_ENTRY, readScopeEntry
)
import struct
from .DLLs.emu_helpers.handles import HandlesDict
from dataclasses import dataclass, field
from typing import Optional, Callable, Any

# Frame-based handler EXCEPTION_DISPOSITION (used by _except_handler3/4, etc.)
DISP_CONTINUE_EXECUTION = 0
DISP_CONTINUE_SEARCH    = 1
DISP_NESTED_EXCEPTION   = 2
DISP_COLLIDED_UNWIND    = 3
# Filter return values (VEH, VCH, __except filter, top-level filter)
FILTER_CONTINUE_EXECUTION = 0xFFFFFFFF
FILTER_CONTINUE_SEARCH    = 0x00000000
FILTER_EXECUTE_HANDLER    = 0x00000001

#Other Constants
SEH_CHAIN_END_32              = 0xFFFFFFFF
SEH_RETURN_ADDR               = 0x00DEAD00
UNWIND_RETURN_ADDR            = 0x00DEAD10
VEH_RETURN_ADDR               = 0x00DEAD20
VCH_RETURN_ADDR               = 0x00DEAD30
SEHOP_SENTINEL_DEFAULT        = 0x00DEAD40
SEH_DISPATCHER_MARKER_HANDLER = 0x00DEAD50  # stub: returns ExceptionContinueSearch
SEH_DISPATCHER_MARKER_FRAME   = 0x00DEAD60  # synthetic EXCEPTION_REGISTRATION_RECORD
STATUS_GUARD_PAGE_VIOLATION   = 0x80000001
STATUS_DATATYPE_MISALIGNMENT  = 0X80000002
STATUS_BREAKPOINT             = 0x80000003
STATUS_SINGLE_STEP            = 0x80000004
STATUS_NONCONTINUABLE_EXCEPTION = 0XC0000025
STATUS_ACCESS_VIOLATION       = 0xC0000005
STATUS_INVALID_HANDLE         = 0xC0000008
STATUS_ILLEGAL_INSTRUCTION    = 0xC000001D
STATUS_ARRAY_BOUNDS_EXCEEDED  = 0XC000008C
STATUS_FLOAT_DIVIDE_BY_ZERO   = 0XC000008E
STATUS_FLOAT_INVALID_OPERATION = 0XC0000090
STATUS_INTEGER_DIVIDE_BY_ZERO   = 0XC0000094
STATUS_FLOAT_INEXACT_RESULT   = 0xC000008F
STATUS_FLOAT_OVERFLOW         = 0XC0000091
STATUS_INTEGER_OVERFLOW       = 0XC0000095
STATUS_FLOAT_UNDERFLOW        = 0XC0000093
STATUS_STACK_OVERFLOW         = 0xC00000FD
EXCEPTION_UNWINDING = 0x2
EH3_TOPMOST_TRY_LEVEL = 0xFFFFFFFF  # -1
EH4_TOPMOST_TRY_LEVEL = 0xFFFFFFFE  # -2
EH4_NO_GS_COOKIE      = 0xFFFFFFFE  # -2

global EH3_VA 
global EH4_VA
global cached_security_cookie
global eh4cookieaddr
EH3_VA = None
EH4_VA = None
cached_security_cookie = None
eh4cookieaddr = None

@dataclass
class ExceptionDispatch:
    # --- identity of the exception (constant for this whole event) ---
    except_code:  int = 0
    except_flags: int = 0
    except_addr:  int = 0
    exc_info:     Optional[list] = None
    prev_pc:      int = 0

    # --- the package (built once, flows VEH → SEH → VCH) ---
    p_record:  int = 0
    p_context: int = 0
    p_ptrs:    int = 0
    saved_esp: int = 0

    # --- per-phase state ---
    run_VEH:    set = field(default_factory=set)
    run_VCH:    set = field(default_factory=set)
    veh_index: int = 0
    vch_index: int = 0


    # --- SEH states --- 
    frame:       int = 0
    in_unhandled_filter: bool = False

    # --- EH4/3 states ---
    scope_ptr:       int = 0      
    scope_header:    int = 0      # EH4-only
    saved_ebp:       int = 0
    try_level:       int = 0
    entry_try_level: int = 0
    in_filter:       bool = False
    is_eh4:          bool = False

    # --- Unwind States ---
    queue:        list = field(default_factory=list)
    ret_eax:      int  = 0
    real_ret:     int  = 0
    real_esp:     int  = 0
    continuation: Optional[Callable] = None
    in_finally:   bool = False

    # ---- internal emulator redirectt ---
    redirect_eip: int = 0

    # --- dispatcher marker (NT-style fs:[0] shadow for generic handler calls) ---
    dispatcher_marker_active:    bool = False
    dispatcher_marker_saved_fs0: int  = 0

exceptionStack = []

class WindowsException(UcError): ...

########################VEH############################

def dispatchVEH(uc, em, except_code: int, except_flags: int = 0,
                 except_address: int = 0,
                 exception_information: list = None, resume_eip: int=None, parent_record: int=0):
    
    handlers = em.vehHandlers
    print(f"[VEH] dispatchVEH called")
    print(f"[VEH]   except_code    = 0x{except_code:08X}")
    print(f"[VEH]   except_flags   = 0x{except_flags:08X}")
    print(f"[VEH]   except_address = 0x{except_address:08X}")
    print(f"[VEH]   handler count  = {len(handlers)}")
    ebp = uc.reg_read(UC_X86_REG_EBP)
    ebp_minus_18 = (ebp - 0x18) & 0xFFFFFFFF
    stored_esp = int.from_bytes(bytes(uc.mem_read(ebp_minus_18, 4)), 'little') 
    print("ESP: ", hex(stored_esp))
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
        if em.esp_override:
            context.Esp = em.esp_override
            em.esp_override = None
        if resume_eip is not None:
            context.Eip = resume_eip 
        print(f"[VEH]   context snapshot: EIP=0x{context.Eip:08X}  ESP=0x{context.Esp:08X}")

        resume_esp = getattr(em, 'esp_override', None)
        if resume_esp is not None:
            em.esp_override = None
            print(f"[VEH]   applying esp_override: 0x{resume_esp:08X}")
            context.Esp = resume_esp

        p_record  = exceptionAlloc(uc, C.sizeof(EXCEPTION_RECORD.EXCEPTION_RECORD32))
        p_context = exceptionAlloc(uc, C.sizeof(CONTEXT.CONTEXT32))
        p_ptrs    = exceptionAlloc(uc, C.sizeof(EXCEPTION_POINTERS.EXCEPTION_POINTERS32))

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

        currentDispatch = ExceptionDispatch(
            except_code=except_code, except_flags=except_flags,
            except_addr=except_address, exc_info=exception_information,
            prev_pc=except_address,
            p_record=p_record, p_context=p_context, p_ptrs=p_ptrs,
            saved_esp=context.Esp,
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
    info = exceptionStack[-1]
    veh_index = info.veh_index
    if veh_index >= len(handlers):
        print("[VEH]   exhausted all VEH handlers — falling through to SEH")

        # Capture the package + ESP BEFORE clearVEHState zeros them out
        p_record  = info.p_record
        p_context = info.p_context
        p_ptrs    = info.p_ptrs
        saved_esp = info.saved_esp
        removeVEHHandlers(em)

        print(f"[VEH]   SEH fallthrough: p_record=0x{p_record:08X}  "
              f"p_context=0x{p_context:08X}  p_ptrs=0x{p_ptrs:08X}  "
              f"esp=0x{(saved_esp or 0):08X}")

        if saved_esp is not None:
            em.esp_override = saved_esp

        dispatchSEH(uc, em)
        return

    hv = handlers[veh_index]
    h = HandlesDict.get(hv)
    if h is None or hv in info.run_VEH:
        info.veh_index+=1
        return vehCallNext(uc,em)
    handler_va = h.data["handlerFunc"]
    esp = uc.reg_read(UC_X86_REG_ESP)
    esp -= 4
    uc.mem_write(esp, info.p_ptrs.to_bytes(4, 'little'))
    esp -= 4
    uc.mem_write(esp, VEH_RETURN_ADDR.to_bytes(4, 'little'))
    uc.reg_write(UC_X86_REG_ESP, esp)
    uc.reg_write(UC_X86_REG_EIP, handler_va)
    info.run_VEH.add(hv)
    print(f"[VEH]   EIP set to 0x{handler_va:08X}  ESP set to 0x{esp:08X}")


def continueVEH(uc, em):
    ret_val = uc.reg_read(UC_X86_REG_EAX)
    info = exceptionStack[-1]
    print(f"[VEH] continueVEH: EAX=0x{ret_val:08X} ({ret_val})")
    if ret_val == FILTER_CONTINUE_EXECUTION:
        record = readExceptionRecord(uc, info.p_record, em.arch)
        removeVEHHandlers(em)
        # EXCEPTION_NONCONTINUABLE — handler isn't allowed to resume
        if record.ExceptionFlags & 0x1:
            saved_esp = info.saved_esp
            prev_pc   = info.except_addr
            parent = info.p_record
            discarded = exceptionStack.pop()
            raiseNoncontinuable(uc,em,prev_pc,saved_esp, parent)
            return
        # Hand the SAME record/context/ptrs to VCH — do not snapshot, do not edit Eip.
        p_record, p_context, p_ptrs = info.p_record, info.p_context, info.p_ptrs
        dispatched = dispatchVCH(uc, em)
        if not dispatched:
            discarded = exceptionStack.pop()
            ctx = readContext(uc, p_context, em.arch)
            restoreContext(uc, ctx, em.arch)
        return
    # Any other value == EXCEPTION_CONTINUE_SEARCH (0)
    print(f"[VEH]   handler returned EXCEPTION_CONTINUE_SEARCH — advancing to next handler")
    info.veh_index += 1
    vehCallNext(uc, em)

########################VCH############################

def dispatchVCH(uc, em):
    info = exceptionStack[-1]
    except_code = info.except_code
    except_flags = info.except_flags
    except_address  = info.except_addr
    exception_information = info.exc_info

    handlers = em.vchHandlers
    print(f"[VCH] dispatchVCH called")
    print(f"[VCH]   except_code    = 0x{except_code:08X}")
    print(f"[VCH]   except_flags   = 0x{except_flags:08X}")
    print(f"[VCH]   except_address = 0x{except_address:08X}")
    print(f"[VCH]   handler count  = {len(handlers)}")

    if not handlers:
        # Caller restores context and clears handlers if need be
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
        p_record  = info.p_record
        p_context = info.p_context
        p_ptrs    = info.p_ptrs

        print(f"[VCH]: p_record=0x{p_record:08X}  p_context=0x{p_context:08X}  p_ptrs=0x{p_ptrs:08X}")
        print(f"[VCH]   state stored — calling vchCallNext (index=0)")
        vchCallNext(uc, em)
        return True

    except Exception as e:
        print(f"[VCH]   dispatchVCH EXCEPTION: {e}")
        print(traceback.format_exc())
        return False


def vchCallNext(uc, em):
    handlers = em.vchHandlers
    info = exceptionStack[-1]
    print(f"[VCH] vchCallNext: index={info.vch_index}  total_handlers={len(handlers)}")

    if info.vch_index >= len(handlers):
        print(f"[VCH]   exhausted all VCH handlers — resuming execution")
        removeVCHHandlers(em)
        context     = readContext(uc, info.p_context, em.arch)
        restoreContext(uc, context, em.arch)
        discarded = exceptionStack.pop()
        print(f"[VCH]   context restored — resuming execution")
        return

    hv = handlers[info.vch_index]
    h = HandlesDict.get(hv)
    if h is None or hv in info.run_VCH:
        info.vch_index+=1
        return vchCallNext(uc,em)
    info.run_VCH.add(hv)
    handler_va = h.data["handlerFunc"]
    esp = uc.reg_read(UC_X86_REG_ESP)
    print(f"[VCH]   calling handler[{info.vch_index}] = 0x{handler_va:08X}")
    print(f"[VCH]   current ESP = 0x{esp:08X}")
    print(f"[VCH]   pushing EXCEPTION_POINTERS* = 0x{info.p_ptrs:08X}")
    print(f"[VCH]   pushing sentinel return addr = 0x{VCH_RETURN_ADDR:08X}")

    esp -= 4
    uc.mem_write(esp, info.p_ptrs.to_bytes(4, 'little'))
    esp -= 4
    uc.mem_write(esp, VCH_RETURN_ADDR.to_bytes(4, 'little'))
    uc.reg_write(UC_X86_REG_ESP, esp)
    uc.reg_write(UC_X86_REG_EIP, handler_va)
    print(f"[VCH]   EIP set to 0x{handler_va:08X}  ESP set to 0x{esp:08X}")
    return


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
    return (handle.data["refCount"]<=0) and (handle.data["removed"]==True)


def continueVCH(uc, em):
    ret_val = C.c_int32(uc.reg_read(UC_X86_REG_EAX)).value
    info = exceptionStack[-1]
    if ret_val < 0: # FILTER_CONTINUE_EXECUTION
        record = readExceptionRecord(uc, info.p_record, em.arch)
        ctx = readContext(uc, info.p_context, em.arch)
        removeVCHHandlers(em)
        # EXCEPTION_NONCONTINUABLE — handler isn't allowed to resume
        if record.ExceptionFlags & 0x1:
            saved_esp = info.saved_esp
            prev_pc   = info.except_addr
            parent = info.p_record
            discarded = exceptionStack.pop()
            raiseNoncontinuable(uc,em,prev_pc,saved_esp, parent)
            return
        
        restoreContext(uc, ctx, em.arch)
        discarded = exceptionStack.pop()
        return

    info.vch_index += 1
    vchCallNext(uc, em)

########################EH4 and EH4 Helpers############################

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
    info = exceptionStack[-1]
    eh4_va = getEH4VA()
    if not eh4_va:
        return False

    if handler_va == eh4_va:
        info.is_eh4=True
        return True

    try:
        stub = bytes(uc.mem_read(handler_va, 6))
        if stub[0] == 0xFF and stub[1] == 0x25:
            iat_slot = int.from_bytes(stub[2:6], 'little')
            target   = int.from_bytes(bytes(uc.mem_read(iat_slot, 4)), 'little')
            if target == eh4_va:
                info.is_eh4=True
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

            def inImage(p: int) -> bool:
                return (0x10000 < p < 0x80000000
                        and not (0x10000000 <= p <= 0x20000000)
                        and readableMemory(uc, p, 12))

            rawinImage = inImage(raw_scope)
            if not rawinImage and level_valid and ebp_valid:
                cookie  = getSecurityCookie(uc, em)
                decoded = decodeScopePtr(raw_scope, cookie)
                if cookie and inImage(decoded):
                    info.is_eh4=True
                    return True
        except Exception as e:
            print(f"[EH4] structural check failed: {e}")

    return False


def isExceptHandler3(uc, handler_va: int, frame: int = 0, em=None) -> bool:
    info = exceptionStack[-1]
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

            def inImage(p: int) -> bool:
                return (0x10000 < p < 0x80000000
                        and not (0x10000000 <= p <= 0x20000000)
                        and readableMemory(uc, p, 12))

            rawinImage = inImage(raw_scope)


            if rawinImage and level_valid and ebp_valid:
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

    def rd_s32(addr: int) -> int:
        return C.c_int32(int.from_bytes(bytes(uc.mem_read(addr, 4)), 'little')).value

    def rd_u32(addr: int) -> int:
        return int.from_bytes(bytes(uc.mem_read(addr, 4)), 'little')

    try:
        gs_off  = rd_s32(scope_header + 0x00)
        gs_xoff = rd_s32(scope_header + 0x04)
        eh_off  = rd_s32(scope_header + 0x08)
        eh_xoff = rd_s32(scope_header + 0x0C)

        if gs_off != -2:
            gs_slot     = (frame_pointer + gs_off)  & 0xFFFFFFFF
            gs_xor_addr = (frame_pointer + gs_xoff) & 0xFFFFFFFF
            gs_val      = rd_u32(gs_slot)
            gs_decoded  = (gs_val ^ gs_xor_addr) & 0xFFFFFFFF
            if gs_decoded != cookie:
                print(f"[EH4-COOKIE] GS mismatch: got=0x{gs_decoded:x} expected=0x{cookie:x}")
                return False
        eh_slot     = (frame_pointer + eh_off)  & 0xFFFFFFFF
        eh_xor_addr = (frame_pointer + eh_xoff) & 0xFFFFFFFF
        eh_val      = rd_u32(eh_slot)
        eh_decoded  = (eh_val ^ eh_xor_addr) & 0xFFFFFFFF
        if eh_decoded != cookie:
            return False
        return True

    except Exception as e:
        print(f"[EH4-COOKIE] validation error: {e}")
        return False



########################### RTLUnwind ##########################################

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
                   return_value: int, hook_esp: int, target_ip: int=0):
    from beast.beast.DLLs.emu_helpers.structures import getSEHChainHead, setSEHChainHead

    print(f"[UNWIND] rtlUnwindChain: target=0x{target_frame:x}  "
          f"p_exc_record=0x{p_exc_record:x}  return_value=0x{return_value:x}")

    # RtlUnwind is a public API: it may be called DURING an exception (an
    # __except accept path) or STANDALONE (longjmp / return-out-of-__try).
    # In the standalone case the stack is empty, so push a synthetic frame
    # to carry the unwind state. Track whether we pushed so we can pop it
    # on the no-finally early return.
    pushed_synthetic = False
    if not exceptionStack:
        exceptionStack.append(ExceptionDispatch(
            p_record  = p_exc_record,
            saved_esp = uc.reg_read(UC_X86_REG_ESP),
        ))
        pushed_synthetic = True
    info = exceptionStack[-1]

    unwind_queue: list[tuple[int, int]] = []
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
                current_level = int.from_bytes(
                    bytes(uc.mem_read(frame + 0x0C, 4)), 'little')
            except Exception:
                current_level = 0xFFFFFFFF
            topmost = EH4_TOPMOST_TRY_LEVEL if is_eh4 else EH3_TOPMOST_TRY_LEVEL
            unwind_queue.extend(collectFinallys(uc, em, frame, current_level, topmost))
        else:
            # Non-EH3/EH4 frame: call its handler in unwind mode so it can
            # do its own cleanup. Only meaningful if we actually have a record.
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

    # Truncate the SEH chain to the target — this happens whether or not any
    # __finally blocks were found. A no-finally unwind still removes frames.
    new_head = SEH_CHAIN_END_32 if target_frame == 0 else target_frame
    setSEHChainHead(uc, em.arch, new_head)
    print(f"[UNWIND] fs:[0] → 0x{new_head:x}")

    if not unwind_queue:
        uc.reg_write(UC_X86_REG_EAX, return_value & 0xFFFFFFFF)
        
        # Read return address from top of stack, do stdcall cleanup
        ret_eip = int.from_bytes(bytes(uc.mem_read(hook_esp, 4)), 'little')
        new_esp = hook_esp + 4 + 16   # pop return address + 4 stdcall args
        
        # target_ip overrides if provided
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

        # Existing real_ret resume path (used by RtlUnwind).
        print(f"[UNWIND] queue drained, resuming at 0x{info.real_ret:x}  "
              f"EAX=0x{info.ret_eax:x}")
        if info.real_esp:
            uc.reg_write(UC_X86_REG_ESP, info.real_esp)
        uc.reg_write(UC_X86_REG_EAX, info.ret_eax)
        uc.reg_write(UC_X86_REG_EIP, info.real_ret)
        info.real_esp = 0
        info.queue      = []
        info.real_ret   = 0
        info.ret_eax    = 0
        info.in_finally = False
        discarded = exceptionStack.pop()
        return

    saved_ebp, finally_addr = info.queue.pop(0)
    print(f"[UNWIND] executing __finally @ 0x{finally_addr:x}  "
          f"ebp=0x{saved_ebp:x}  "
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



def readableMemory(uc, addr: int, size: int):
    try:
        uc.mem_read(addr, size)
        return True
    except:
        return False


##########################SEH#########################################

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
                        (VEH_RETURN_ADDR, 'VEH sentinel'),
                        (VCH_RETURN_ADDR, 'VCH sentinel')):
        try:
            mu.mem_read(addr, 1)
        except:
            try:
                mu.mem_write(addr, b'\xC3')
            except Exception as e:
                print(f"[SEH] failed to initialize {label}: {e}")

    # Dispatcher marker stub. NT's exception dispatcher pushes a marker
    # registration record onto fs:[0] before invoking each handler;
    # _UnwindNestedFrames (in __CxxFrameHandler3) captures fs:[0] at entry,
    # lets RtlUnwind set fs:[0]=target frame, then relinks:
    #     [saved_fs0].Next = current_fs0
    # If saved_fs0 IS the target frame, that becomes target.Next = target —
    # a self-loop. We mirror NT by pushing a marker with a no-op handler
    # before every generic callSEHHandler invocation.
    #
    # Stub bytes: mov eax, 1 ; ret 16   (B8 01 00 00 00 C2 10 00)
    # Returns EXCEPTION_CONTINUE_SEARCH for the stdcall 4-arg signature.
    try:
        mu.mem_write(SEH_DISPATCHER_MARKER_HANDLER,
                     b'\xB8\x01\x00\x00\x00\xC2\x10\x00')
    except Exception as e:
        print(f"[SEH] failed to initialize dispatcher marker stub: {e}")

def pushDispatcherMarker(uc, em, info, frame: int = None):
    """Install the dispatcher marker as fs:[0] before invoking a generic
    SEH handler. The marker shadows whichever chain frame is about to be
    dispatched, so _UnwindNestedFrames' relink writes to the marker's Next
    field instead of corrupting the catch frame's Next.

    Skipped on 64-bit (table-based EH, no fs:[0] chain) and on re-entry
    where a marker is already at fs:[0] (nested exception during a handler).
    """
    if em.arch != 32:
        return
    if frame is None:
        frame = getSEHChainHead(uc, em.arch)
    if frame == SEH_DISPATCHER_MARKER_FRAME:
        # Outer marker still in place — don't double-install.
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
    """Restore fs:[0] to its pre-push value if a marker was installed.

    Called at the top of continueSEH. If control transferred away from the
    dispatch loop (catch body via NLG, etc.), continueSEH doesn't fire and
    the marker stays at fs:[0] until user code's function epilogue
    overwrites it from its own saved Next — harmless because the marker
    frame has a fixed address and a no-op handler.
    """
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


def dispatchSEH(uc, em):
    global outFile
    if em.arch != 32:
        print("[SEH] 64-bit not yet implemented")
        return False
    try:
        info = exceptionStack[-1]
        head = getSEHChainHead(uc, em.arch)
        # SEHOP chain validation
        print(f"[SEH-CHAIN-DUMP] fs:[0] = {hex(head)}")
        frame = head
        depth = 0
        while frame != 0xFFFFFFFF and depth < 10:
            try:
                data = bytes(uc.mem_read(frame, 8))
                next_ptr = int.from_bytes(data[0:4], 'little')
                handler = int.from_bytes(data[4:8], 'little')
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
        reg = readExceptionRegistration(uc, head, em.arch)
        sentinel = getattr(em, "sehop_sentinel", SEHOP_SENTINEL_DEFAULT)
        if reg.Handler == sentinel:
            return dispatchUnhandled(uc, em)
        is_eh4 = isExceptHandler4(uc, reg.Handler, frame=head, em=em)
        is_eh3 = (not is_eh4) and isExceptHandler3(uc, reg.Handler, frame=head, em=em)
        print(f"[SEH] dispatchSEH: head=0x{head:x} Handler=0x{reg.Handler:x} is_eh4={is_eh4} is_eh3={is_eh3}")
        allowed, reason = validateSafeSEH(uc, em, reg.Handler)
        if not allowed:
            print(f"[SafeSEH] REJECT @ frame 0x{head:x}: {reason}")
            if getattr(em, "safeseh_enforce", False):
                print(f"[SafeSEH] enforcement enabled — terminating dispatch")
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
        print(f"[SEH] dispatchSEH EXCEPTION: {e}")
        print(traceback.format_exc())
        return False

def callSEHHandler(uc, em, handler: int):
    esp = uc.reg_read(UC_X86_REG_ESP)
    info = exceptionStack[-1]
    def push(val):
        nonlocal esp
        esp -= 4
        uc.mem_write(esp, val.to_bytes(4, 'little'))

    push(0)              # dispatcher
    push(info.p_context)      # context*
    push(info.frame)          # frame (EXCEPTION_REGISTRATION*)
    push(info.p_record)       # record*
    push(SEH_RETURN_ADDR)  # return address → sentinel RET

    uc.reg_write(UC_X86_REG_ESP, esp)
    uc.reg_write(UC_X86_REG_EIP, handler)
    uc.reg_write(UC_X86_REG_EBX, 0xFFFFFFFF)  

    print(f"[SEH] → handler 0x{handler:x}  esp=0x{esp:x}")


# ============================================================
# dispatchUnhandled
# ============================================================
def dispatchUnhandled(uc, em) -> bool:
    global outFile
    if em.unhandled_exception_filter == 0:
        outFile.write("[SEH] no UnhandledExceptionFilter registered - stopping")
        print("[SEH] no UnhandledExceptionFilter registered - stopping")
        discarded = exceptionStack.pop()
        uc.emu_stop()
        return False
    info = exceptionStack[-1]
    ctx = readContext(uc, info.p_context, em.arch)
    print(f"[SEH] → UnhandledExceptionFilter at 0x{em.unhandled_exception_filter:x}")
    info.in_unhandled_filter = True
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


def continueSEH(uc, em):
    global outFile
    if em.arch != 32:
        print("[SEH] 64-bit continueSEH not yet implemented")
        return
    info = exceptionStack[-1]
    eh4 = info.is_eh4
    popDispatcherMarker(uc, em, info)
    in_filter = info.in_filter
    ret_val = uc.reg_read(UC_X86_REG_EAX)
    esp = uc.reg_read(UC_X86_REG_ESP)
    head = getSEHChainHead(uc, em.arch)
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

            if ret_val == 0xFFFFFFFF:  # EXCEPTION_CONTINUE_EXECUTION
                ctx = readContext(uc, info.p_context, em.arch)
                rec = readExceptionRecord(uc, info.p_record, em.arch)
                if rec.ExceptionFlags & 0x1:   
                    prev_pc = info.prev_pc
                    saved_esp = info.saved_esp
                    parent = info.p_record
                    discarded = exceptionStack.pop()
                    raiseNoncontinuable(uc,em,prev_pc,saved_esp, parent)
                    return
                uc.mem_write(info.p_context, bytes(ctx))
                
                print(f"[SEH] handing off to VCH dispatch")
                dispatched = dispatchVCH(uc, em)
                if not dispatched:
                    discarded = exceptionStack.pop()
                    restoreContext(uc, ctx, em.arch)
                    print(f"[SEH] context restored — resuming execution")
                    print(f"[SEH] UEF: resuming at 0x{ctx.Eip:08x}")

            elif ret_val == 0x0:       # EXCEPTION_CONTINUE_SEARCH — nothing handled it
                print("[SEH] UEF: EXCEPTION_CONTINUE_SEARCH — no handler, stopping")
                outFile.write("[SEH] UEF: EXCEPTION_CONTINUE_SEARCH — no handler, stopping")
                discarded = exceptionStack.pop()
                uc.emu_stop()
            else:                      # EXCEPTION_EXECUTE_HANDLER (1) — crash dialog / terminate
                print(f"[SEH] UEF: EXCEPTION_EXECUTE_HANDLER — terminating")
                outFile.write(f"[SEH] UEF: EXCEPTION_EXECUTE_HANDLER — terminating")
                discarded = exceptionStack.pop()
                uc.emu_stop()
            return

        ret_val = uc.reg_read(UC_X86_REG_EAX)
        print(f"[SEH] continueSEH: ret_val=0x{ret_val:x}  "
              f"frame=0x{info.frame:x}  "
              f"prev_pc=0x{info.prev_pc:x}  "
              f"saved_esp=0x{info.saved_esp:x}")

        if ret_val == DISP_CONTINUE_EXECUTION:
            print("[SEH] ExceptionContinueExecution")
            ctx = readContext(uc, info.p_context, em.arch)
            rec = readExceptionRecord(uc, info.p_record, em.arch)
            if rec.ExceptionFlags & 0x1:   
                prev_pc = info.prev_pc
                saved_esp = info.saved_esp
                parent = info.p_record
                discarded = exceptionStack.pop()
                raiseNoncontinuable(uc,em,prev_pc,saved_esp, parent)
                return
            uc.mem_write(info.p_context, bytes(ctx))
            print(f"[SEH] handing off to VCH dispatch")
            dispatched = dispatchVCH(uc, em)
            if not dispatched:
                discarded = exceptionStack.pop()
                restoreContext(uc, ctx, em.arch)
                print(f"[SEH] context restored — resuming execution")

        elif ret_val == DISP_CONTINUE_SEARCH:
            reg = readExceptionRegistration(uc, info.frame, em.arch)
            next_frame = reg.Next

            if next_frame == SEH_CHAIN_END_32 or next_frame == 0:
                dispatchUnhandled(uc, em)
            else:
                info.frame = next_frame
                next_reg = readExceptionRegistration(uc, next_frame, em.arch)
                sentinel = getattr(em, "sehop_sentinel", SEHOP_SENTINEL_DEFAULT)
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
                if isExceptHandler4(uc, next_reg.Handler, frame=next_frame,em=em):
                    handleEH4(uc, em, next_frame)
                elif isExceptHandler3(uc, next_reg.Handler, frame=next_frame, em=em):
                    handleEH3(uc, em, next_frame)
                else:
                    pushDispatcherMarker(uc, em, info, frame=next_frame)
                    callSEHHandler(uc, em, next_reg.Handler)
        elif ret_val in (2, 3): # 2 - NestedException, 3 - Collided Unwind, no special behavior added yet
            reg        = readExceptionRegistration(uc, info.frame, em.arch)
            next_frame = reg.Next
            if next_frame in (SEH_CHAIN_END_32, 0):
                dispatchUnhandled(uc, em)
            else:
                info.frame = next_frame
                next_reg = readExceptionRegistration(uc, next_frame, em.arch)
                if isExceptHandler4(uc, next_reg.Handler, frame=next_frame,em=em):
                    handleEH4(uc, em, next_frame)
                elif isExceptHandler3(uc, next_reg.Handler, frame=next_frame, em=em):
                    handleEH3(uc, em, next_frame)
                else:
                    callSEHHandler(uc, em, next_reg.Handler)
        else:
            print(f"[SEH] unexpected return value: 0x{ret_val:x} - stopping")
    except Exception as e:
        print(f"[SEH] continueSEH EXCEPTION: {e}")
        print(traceback.format_exc())


def handleEH3(uc, em, frame: int):
    try:
        print(f"[EH3] handleEH3 entered  frame=0x{frame:x}")
        raw_scope_ptr = bytes(uc.mem_read(frame + 0x08, 4))
        scope_ptr     = int.from_bytes(raw_scope_ptr, 'little')

        raw_try_level = bytes(uc.mem_read(frame + 0x0C, 4))
        try_level     = int.from_bytes(raw_try_level, 'little')

        saved_ebp = frame + 0x10
        if try_level == EH3_TOPMOST_TRY_LEVEL or scope_ptr == 0:
            eh3EmitContinue(uc)
            return
        info = exceptionStack[-1]
        info.scope_ptr  = scope_ptr
        info.saved_ebp  = saved_ebp
        info.try_level  = try_level
        info.entry_try_level = try_level
        info.in_filter  = False

        eh3TryScope(uc, em)

    except Exception as e:
        print(f"[EH3] handleEH3 EXCEPTION: {e}")
        print(traceback.format_exc())

def eh3TryScope(uc, em):
    visited = set()
    info = exceptionStack[-1]
    print(f"[EH3] eh3TryScope entered  scope_ptr=0x{info.scope_ptr:x}  try_level={info.try_level}  entry_try_level={info.entry_try_level}")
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
        print("FilterFunc: ",entry.FilterFunc)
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
        f"HandlerFunc=0x{entry.HandlerFunc:x}  level={level}  "
        f"in_filter will be True")
        from unicorn.x86_const import UC_X86_REG_EBP
        uc.reg_write(UC_X86_REG_EBP, saved_ebp)
        uc.reg_write(UC_X86_REG_EIP, entry.FilterFunc)
        info.redirect_eip = entry.FilterFunc
        info.in_filter = True

        try:
            p_ptrs_val   = int.from_bytes(bytes(uc.mem_read(slot_addr,    4)), 'little')
            p_record_val = int.from_bytes(bytes(uc.mem_read(p_ptrs_val,   4)), 'little')
            exc_code_val = int.from_bytes(bytes(uc.mem_read(p_record_val, 4)), 'little')
        except Exception as e:
            print(f"[EH3] chain read failed: {e}")
        return


def eh3FilterReturned(uc, em):
    info =exceptionStack[-1]
    info.in_filter = False
    filter_result = C.c_int32(uc.reg_read(UC_X86_REG_EAX)).value
    level         = info.try_level
    entry         = readScopeEntry(uc, info.scope_ptr, level)
    ret = uc.reg_read(UC_X86_REG_EAX)
    print(f"[EH3] eh3FilterReturned entered  EAX=0x{ret:x}  try_level={info.try_level}")

    if filter_result > 0: #FILTER_EXECUTE_HANDLER
        eh3AcceptHandler(uc, em, entry)

    elif filter_result == 0: #FILTER_CONTINUE_SEARCH
        info.try_level = entry.EnclosingLevel & 0xFFFFFFFF
        eh3TryScope(uc, em)

    else:
        ctx = readContext(uc, info.p_context, em.arch)
        uc.mem_write(info.p_context, bytes(ctx))
        print(f"[EH3] handing off to VCH dispatch")
        rec = readExceptionRecord(uc, info.p_record, em.arch)
        if rec.ExceptionFlags & 0x1:   
            prev_pc = info.prev_pc
            saved_esp = info.saved_esp
            parent = info.p_record
            discarded = exceptionStack.pop()
            raiseNoncontinuable(uc,em,prev_pc,saved_esp, parent)
            return
        
        dispatched = dispatchVCH(uc, em)
        if not dispatched:
            discarded = exceptionStack.pop()
            restoreContext(uc, ctx, em.arch)
            print(f"[EH3] context restored — resuming execution")

def eh3AcceptHandler(uc, em, entry):
    """Filter returned EXECUTE_HANDLER.
    Run global+local unwind, then transfer to __except body.
    """
    info = exceptionStack[-1]
    frame           = info.frame
    saved_ebp       = info.saved_ebp
    handler_addr    = entry.HandlerFunc
    enclosing_level = entry.EnclosingLevel & 0xFFFFFFFF
    entry_level     = info.entry_try_level

    print(f"[EH3] accept @ 0x{handler_addr:x}  frame=0x{frame:x}  "
          f"entry_level={entry_level} -> enclosing={enclosing_level}")

    # --- Build unwind queue ----------------------------------------------
    # (1) Global unwind: all __finally in frames newer than the handling frame.
    unwind_queue: list[tuple[int, int]] = []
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

    # (2) Local unwind: within the handling frame, from the level we were
    #     at when the exception fired down to (not including) enclosing_level.
    unwind_queue.extend(collectFinallys(uc, em, frame, entry_level, enclosing_level))

    # --- Update SEH chain head to the handling frame ---------------------
    setSEHChainHead(uc, em.arch, frame)
    print(f"[EH3] fs:[0] → 0x{frame:x}")

    # --- Continuation: capture by closure BEFORE clearing state ----------
    def jumpToExcept(uc, em):
        ebp_minus_18 = (saved_ebp - 0x18) & 0xFFFFFFFF
        try:
            stored_esp = int.from_bytes(bytes(uc.mem_read(ebp_minus_18, 4)), 'little')
        except Exception:
            stored_esp = frame + 0x18

        print(f"[EH3 jump] frame=0x{frame:x}  saved_ebp=0x{saved_ebp:x}  "
              f"ebp_minus_18=0x{ebp_minus_18:x}  stored_esp=0x{stored_esp:x}  "
              f"frame_addr=0x{frame:x}  "
              f"stored_esp_vs_frame={'ABOVE(ok)' if stored_esp > frame else 'BELOW/EQUAL(BUG)'}")

        # The handling frame must remain below stored_esp on the stack.
        # If stored_esp <= frame, the frame record is in free stack space
        # and will get clobbered by the next function's prologue.
        if stored_esp <= frame:
            print(f"[EH3 jump] WARNING: stored_esp 0x{stored_esp:x} <= frame 0x{frame:x} "
                  f"— clamping to frame+0x10 to preserve SEH record")
            stored_esp = frame + 0x10  # keep the frame record intact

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

    info.queue = unwind_queue
    info.continuation = jumpToExcept
    info.real_ret = 0
    info.ret_eax = 0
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
        saved_ebp = frame + 0x10
        info = exceptionStack[-1]

        cookie    = getSecurityCookie(uc, em)
        scope_ptr = decodeScopePtr(raw_scope_ptr, cookie)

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

        info.frame   = frame
        info.scope_ptr      = scope_entries_base
        info.scope_header   = scope_header   
        info.saved_ebp      = saved_ebp
        info.try_level      = try_level
        info.entry_try_level = try_level
        info.in_filter      = False

        eh4TryScope(uc, em)

    except Exception as e:
        print(f"[EH4] handleEH4 EXCEPTION: {e}")
        print(traceback.format_exc())


def eh4TryScope(uc, em):
    visited = set()
    info = exceptionStack[-1]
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
        info.in_filter = True
        try:
            p_ptrs_val   = int.from_bytes(bytes(uc.mem_read(slot_addr,    4)), 'little')
            p_record_val = int.from_bytes(bytes(uc.mem_read(p_ptrs_val,   4)), 'little')
            exc_code_val = int.from_bytes(bytes(uc.mem_read(p_record_val, 4)), 'little')
        except Exception as e:
            print(f"[EH4] chain read failed: {e}")
        return

def eh4AcceptHandler(uc, em, entry):
    """Filter returned EXECUTE_HANDLER.
    Validate cookies, run global+local unwind, then transfer to __except body.
    """
    info = exceptionStack[-1]
    frame           = info.frame
    saved_ebp       = info.saved_ebp
    handler_addr    = entry.HandlerFunc
    enclosing_level = entry.EnclosingLevel & 0xFFFFFFFF
    entry_level     = info.entry_try_level
    scope_header    = info.scope_header

    # Cookie check (preserved from old inline path)
    if not eh4ValidateCookies(uc, em, scope_header, saved_ebp):
        print("[EH4] cookie validation failed in accept_handler → CONTINUE_SEARCH")
        eh4EmitContinue(uc)
        return

    ebp_minus_18 = (saved_ebp - 0x18) & 0xFFFFFFFF
    stored_esp   = int.from_bytes(bytes(uc.mem_read(ebp_minus_18, 4)), 'little')

    print(f"[EH4] accept @ 0x{handler_addr:x}  frame=0x{frame:x}  "
          f"entry_level={entry_level} -> enclosing={enclosing_level}  "
          f"stored_esp=0x{stored_esp:x}")

    # --- Build unwind queue (same shape as EH3 accept) -------------------
    unwind_queue: list[tuple[int, int]] = []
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
        discarded = exceptionStack.pop()
        print(f"[EH4] entered __except body @ 0x{handler_addr:x}")

    if not unwind_queue:
        jumpToExcept(uc, em)
        return

    info.queue = unwind_queue
    info.continuation = jumpToExcept
    info.real_ret = 0
    info.ret_eax = 0
    print(f"[EH4] queued {len(unwind_queue)} __finally block(s) before handler")
    unwindExecuteNext(uc, em)

def eh4FilterReturned(uc, em):
    info = exceptionStack[-1] 
    info.in_filter = False
    filter_result = C.c_int32(uc.reg_read(UC_X86_REG_EAX)).value
    level         = info.try_level
    entry         = readScopeEntry(uc, info.scope_ptr, level)


    if filter_result > 0: #execute handler
        eh4AcceptHandler(uc, em, entry)

    elif filter_result == 0: #continue search
        info.try_level = entry.EnclosingLevel & 0xFFFFFFFF
        eh4TryScope(uc, em)

    else: #continue execution
        ctx = readContext(uc, info.p_context, em.arch)
        uc.mem_write(info.p_context, bytes(ctx))
        rec = readExceptionRecord(uc, info.p_record, em.arch)
        if rec.ExceptionFlags & 0x1:   
            prev_pc = info.prev_pc
            saved_esp = info.saved_esp
            parent = info.p_record
            discarded = exceptionStack.pop()
            raiseNoncontinuable(uc,em,prev_pc,saved_esp, parent)
            return
        
        print(f"[EH4] handing off to VCH dispatch")
        dispatched = dispatchVCH(uc, em)
        if not dispatched:
            discarded = exceptionStack.pop()
            restoreContext(uc, ctx, em.arch)
            print(f"[EH4] context restored — resuming execution")


def eh4EmitContinue(uc):
    uc.reg_write(UC_X86_REG_EAX, DISP_CONTINUE_SEARCH)
    esp = uc.reg_read(UC_X86_REG_ESP)
    esp -= 4
    uc.mem_write(esp, SEH_RETURN_ADDR.to_bytes(4, 'little'))
    uc.reg_write(UC_X86_REG_ESP, esp)
    uc.reg_write(UC_X86_REG_EIP, SEH_RETURN_ADDR)




def hook_interrupt(uc, intnum, user_data):
    """UC_HOOK_INTR callback - handles INT3, INT2D, single step."""
    global outFile
    em = user_data
    eip = uc.reg_read(UC_X86_REG_EIP)
    print(f"[SEH] hook_interrupt: intnum=0x{intnum:x}  EIP=0x{eip:x}")

    if intnum == 3:
        dispatchVEH(uc, em,
                     except_code    = STATUS_BREAKPOINT,
                     except_address = eip - 1, # if the breakpoint is 0xCC, this points to the instruction
                     resume_eip     = eip - 1) # if it is CD 03, this points to the 03, which is correct
    elif intnum == 0x2d:
        eax = uc.reg_read(UC_X86_REG_EAX)
        exc_addr  = eip          # Windows uses post-instruction EIP as exception address
        resume    = eip + 1      # Windows skips the byte following INT 2
        if eax in (1, 3, 4, 5): # Vista+ includes 5
            exc_addr += 1        # exception address also bumped in these cases
        dispatchVEH(uc, em,
                    except_code    = STATUS_BREAKPOINT,
                    except_address = exc_addr,
                    resume_eip     = resume)
    elif intnum == 1:
        eflags = uc.reg_read(UC_X86_REG_EFLAGS)
        eflags &= ~0x100
        uc.reg_write(UC_X86_REG_EFLAGS, eflags)
        dispatchVEH(uc, em,
                     except_code    = STATUS_SINGLE_STEP,
                     except_address = eip)
    elif intnum == 0x29:
        ecx = uc.reg_read(UC_X86_REG_ECX)
        print(f"[FASTFAIL] code=0x{ecx:x} at EIP=0x{eip:x} — terminating")
        outFile.write(f"[FASTFAIL] code=0x{ecx:x} at EIP=0x{eip:x} — terminating")
        uc.emu_stop()
        return

    else:
        print(f"[SEH] unhandled interrupt: 0x{intnum:x}")


def raiseNoncontinuable(uc, em, prev_pc, saved_esp, parent=0):
    em.esp_override = saved_esp
    dispatchVEH(uc, em,
                except_code    = STATUS_NONCONTINUABLE_EXCEPTION,
                except_flags   = 0x10,  # EXCEPTION_NESTED_EXCEPTION
                except_address = prev_pc,
                parent_record = parent)


############# SAFE SEH / SEHOP ####################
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
    """Return the address to use as the SEHOP chain terminator's Handler.
    Tries to find the real ntdll!FinalExceptionHandler first; falls back to
    the synthetic sentinel. The validator compares the chain's terminator
    Handler against whatever this returns, so both paths work.
    """
    # Strategy 1: exported symbol (FinalExceptionHandler is not normally
    # exported, but if some future ingest path harvests internal symbols
    # this would pick them up for free).
    try:
        from .peInfo import findApi
        entry = findApi('FinalExceptionHandler')
        if entry and entry.get('va'):
            va = int(entry['va'])
            print(f"[SEHOP] using exported FinalExceptionHandler @ 0x{va:x}")
            return va
    except Exception:
        pass

    # Fallback: synthetic sentinel
    print(f"[SEHOP] using synthetic sentinel 0x{SEHOP_SENTINEL_DEFAULT:x}")
    return SEHOP_SENTINEL_DEFAULT


def installSEHTerminator(uc, em, stack_top: int):
    sentinel = resolveSEHOPSentinel(uc, em)
    em.sehop_sentinel = sentinel
    
    # Write synthetic FinalExceptionHandler at the sentinel:
    #   mov eax, 1   (B8 01 00 00 00)   ; ExceptionContinueSearch
    #   ret          (C3)
    FINAL_HANDLER_BYTES = b'\xB8\x01\x00\x00\x00\xC2\x10\x00'
    try:
        uc.mem_read(sentinel, 1)
    except Exception:
        pass  # already mapped; just write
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
          f"sentinel (synthetic FinalExceptionHandler)=0x{sentinel:x}")


def validateSEHChain(uc, em):
    """Walk fs:[0] -> ... -> terminator. Return (valid: bool, reason: str).

    A valid chain:
      - Each frame address is on the stack.
      - Each frame's Next is either the chain-end marker, or strictly greater
        than the current frame address (chain walks toward higher addresses
        because the stack grows down and older frames sit higher).
      - The terminator's Handler equals em.sehop_sentinel.
    """
    if em.arch != 32:
        return True, "SEHOP not implemented for 64-bit"

    head = getSEHChainHead(uc, em.arch)
    if head in (SEH_CHAIN_END_32, 0):
        return True, "empty chain (no SEH installed)"

    sentinel     = getattr(em, "sehop_sentinel", SEHOP_SENTINEL_DEFAULT)
    stack_top    = getattr(em, "stack_top", None)
    stack_bottom = getattr(em, "stack_bottom", None)

    visited = set()
    frame = head
    hops = 0
    max_hops = 256

    while hops < max_hops:
        hops += 1

        if frame in (SEH_CHAIN_END_32, 0):
            return False, (f"chain ended at marker without reaching sentinel "
                           f"(reached after {hops-1} frame(s))")

        if frame in visited:
            return False, f"chain cycle detected at frame 0x{frame:x}"
        visited.add(frame)

        # Frame address must be on the stack
        if frame != SEH_DISPATCHER_MARKER_FRAME:
            if stack_top is not None and stack_bottom is not None:
                if not (stack_bottom <= frame < stack_top):
                    return False, (f"frame 0x{frame:x} not on stack "
                                   f"[0x{stack_bottom:x}, 0x{stack_top:x})")

        # Read the frame
        try:
            reg = readExceptionRegistration(uc, frame, em.arch)
        except Exception as e:
            return False, f"cannot read frame 0x{frame:x}: {e}"

        # Is this the terminator?
        if reg.Handler == sentinel:
            if reg.Next not in (SEH_CHAIN_END_32, 0):
                return False, (f"terminator at 0x{frame:x} has non-end "
                               f"Next=0x{reg.Next:x}")
            return True, f"chain valid ({hops} frame(s), terminator at 0x{frame:x})"

        # Not the terminator: Next must walk toward higher stack addresses
        if reg.Next not in (SEH_CHAIN_END_32, 0):
            if reg.Next <= frame:
                return False, (f"frame 0x{frame:x} Next=0x{reg.Next:x} does "
                               f"not grow toward stack top")

        frame = reg.Next

    return False, f"chain walk exceeded {max_hops} hops"