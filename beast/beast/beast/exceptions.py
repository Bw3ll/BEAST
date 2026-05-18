import ctypes as C
import traceback
from unicorn.x86_const import UC_X86_REG_EIP, UC_X86_REG_EBP,UC_X86_REG_ESP, UC_X86_REG_EBX, \
                               UC_X86_REG_EAX, UC_X86_REG_EFLAGS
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

global ongoingException
ongoingException = False

SEH_RETURN_ADDR               = 0x00DEAD00
UNWIND_RETURN_ADDR            = 0x00DEAD10
VEH_RETURN_ADDR               = 0x00DEAD20
VCH_RETURN_ADDR               = 0x00DEAD30

# Frame-based handler EXCEPTION_DISPOSITION (used by _except_handler3/4, etc.)
DISP_CONTINUE_EXECUTION = 0
DISP_CONTINUE_SEARCH    = 1
DISP_NESTED_EXCEPTION   = 2
DISP_COLLIDED_UNWIND    = 3

# Filter return values (VEH, VCH, __except filter, top-level filter)
FILTER_CONTINUE_EXECUTION = 0xFFFFFFFF
FILTER_CONTINUE_SEARCH    = 0x00000000
FILTER_EXECUTE_HANDLER    = 0x00000001

SEH_CHAIN_END_32              = 0xFFFFFFFF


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

EH3_TOPMOST_TRY_LEVEL = 0xFFFFFFFF  # -1
EH4_TOPMOST_TRY_LEVEL = 0xFFFFFFFE  # -2
EH4_NO_GS_COOKIE      = 0xFFFFFFFE  # -2

global EH3_VA 
EH3_VA = None 

########################VEH############################

def dispatchVEH(uc, em, except_code: int, except_flags: int = 0,
                 except_address: int = 0,
                 exception_information: list = None, resume_eip=None):

    handlers = getattr(em, 'vehHandlers', [])
    print(f"[VEH] dispatchVEH called")
    print(f"[VEH]   except_code    = 0x{except_code:08X}")
    print(f"[VEH]   except_flags   = 0x{except_flags:08X}")
    print(f"[VEH]   except_address = 0x{except_address:08X}")
    print(f"[VEH]   handler count  = {len(handlers)}")
    for i, hv in enumerate(handlers):
        h = HandlesDict.get(hv)
        fn = h.data["handlerFunc"] if h else 0
        print(f"[VEH]   handler[{i}] = handle=0x{hv:08X}  func=0x{fn:08X}")

    try:
        context = snapshotContext(uc, em.arch)
        if resume_eip is not None:
            context.Eip = resume_eip 
        print(f"[VEH]   context snapshot: EIP=0x{context.Eip:08X}  ESP=0x{context.Esp:08X}")

        resume_esp = getattr(em, 'esp_override', None)
        if resume_esp is not None:
            print(f"[VEH]   applying esp_override: 0x{resume_esp:08X}")
            context.Esp = resume_esp
            em.esp_override = None
        em.seh_saved_esp = context.Esp

        p_record  = _seh_alloc(uc, C.sizeof(EXCEPTION_RECORD.EXCEPTION_RECORD32))
        p_context = _seh_alloc(uc, C.sizeof(CONTEXT.CONTEXT32))
        p_ptrs    = _seh_alloc(uc, C.sizeof(EXCEPTION_POINTERS.EXCEPTION_POINTERS32))

        print(f"[VEH]   alloc: p_record=0x{p_record:08X}  p_context=0x{p_context:08X}  p_ptrs=0x{p_ptrs:08X}")

        if not all([p_record, p_context, p_ptrs]):
            print("[VEH]   ERROR: allocation failed — aborting VEH dispatch")
            return False

        writeExceptionRecord(uc, p_record, em.arch,
                             exception_code        = except_code,
                             exception_flags       = except_flags,
                             exception_address     = except_address,
                             exception_record_ptr  = 0,
                             number_parameters     = len(exception_information)
                                                     if exception_information else 0,
                             exception_information = exception_information)
        uc.mem_write(p_context, bytes(context))
        writeExceptionPointers(uc, p_ptrs, em.arch, p_record, p_context)

        # Stash everything on em so continueVEH can resume the walk
        em.veh_index         = 0
        em.veh_except_code   = except_code
        em.veh_except_flags  = except_flags
        em.veh_except_addr   = except_address
        em.veh_exc_info      = exception_information
        em.veh_p_record      = p_record
        em.veh_p_context     = p_context
        em.veh_p_ptrs        = p_ptrs
        em.seh_prev_pc       = except_address
        em.seh_record_address  = p_record
        em.seh_context_address = p_context
        em.seh_ptrs_address    = p_ptrs

        if not handlers:
            print("[VEH]   no VEH handlers — falling through to SEH")
            return dispatchSEHWithPackage(uc, em, p_record, p_context, p_ptrs)

        print(f"[VEH]   state stored — calling vehCallNext (index=0)")
        vehCallNext(uc, em)
        return True

    except Exception as e:
        print(f"[VEH]   dispatchVEH EXCEPTION: {e}")
        print(traceback.format_exc())
        return False

def vehCallNext(uc, em):
    handlers = getattr(em, 'vehHandlers', [])
    print(f"[VEH] vehCallNext: index={em.veh_index}  total_handlers={len(handlers)}")

    if em.veh_index >= len(handlers):
        print("[VEH]   exhausted all VEH handlers — falling through to SEH")

        # Capture the package + ESP BEFORE clearVEHState zeros them out
        p_record  = em.veh_p_record
        p_context = em.veh_p_context
        p_ptrs    = em.veh_p_ptrs
        saved_esp = getattr(em, 'seh_saved_esp', None)

        print(f"[VEH]   SEH fallthrough: p_record=0x{p_record:08X}  "
              f"p_context=0x{p_context:08X}  p_ptrs=0x{p_ptrs:08X}  "
              f"esp=0x{(saved_esp or 0):08X}")

        clearVEHState(em)

        if saved_esp is not None:
            em.esp_override = saved_esp

        dispatchSEHWithPackage(uc, em, p_record, p_context, p_ptrs)
        return

    hv = handlers[em.veh_index]
    h = HandlesDict.get(hv)
    if h is None:
        em.veh_index+=1
        return vehCallNext(uc,em)
    handler_va = h.data["handlerFunc"]
    esp = uc.reg_read(UC_X86_REG_ESP)
    print(f"[VEH]   calling handler[{em.veh_index}] = 0x{handler_va:08X}")
    print(f"[VEH]   current ESP = 0x{esp:08X}")
    print(f"[VEH]   pushing EXCEPTION_POINTERS* = 0x{em.veh_p_ptrs:08X}")
    print(f"[VEH]   pushing sentinel return addr = 0x{VEH_RETURN_ADDR:08X}")

    esp -= 4
    uc.mem_write(esp, em.veh_p_ptrs.to_bytes(4, 'little'))
    esp -= 4
    uc.mem_write(esp, VEH_RETURN_ADDR.to_bytes(4, 'little'))
    uc.reg_write(UC_X86_REG_ESP, esp)
    uc.reg_write(UC_X86_REG_EIP, handler_va)

    print(f"[VEH]   EIP set to 0x{handler_va:08X}  ESP set to 0x{esp:08X}")


def continueVEH(uc, em):
    ret_val = uc.reg_read(UC_X86_REG_EAX)
    print(f"[VEH] continueVEH: EAX=0x{ret_val:08X} ({ret_val})")
    print(f"[VEH]   veh_index={em.veh_index}  except_code=0x{em.veh_except_code:08X}  except_addr=0x{em.veh_except_addr:08X}")

    if ret_val < 0: # FILTER_CONTINUE_EXECUTION
        record = readExceptionRecord(uc, em.veh_p_record, em.arch)

        # EXCEPTION_NONCONTINUABLE — handler isn't allowed to resume
        if record.ExceptionFlags & 0x1:
            saved_esp = em.seh_saved_esp
            prev_pc   = em.veh_except_addr
            clearVEHState(em)
            raiseNoncontinuable(uc,em,prev_pc,saved_esp)
            return

        # Hand the SAME record/context/ptrs to VCH — do not snapshot, do not edit Eip.
        p_record, p_context, p_ptrs = em.veh_p_record, em.veh_p_context, em.veh_p_ptrs
        clearVEHState(em)

        dispatched = dispatchVCHWithPackage(uc, em, p_record, p_context, p_ptrs)
        if not dispatched:
            ctx = readContext(uc, p_context, em.arch)
            restoreContext(uc, ctx, em.arch)
        return


    # Any other value == EXCEPTION_CONTINUE_SEARCH (0)
    print(f"[VEH]   handler returned EXCEPTION_CONTINUE_SEARCH — advancing to next handler")
    em.veh_index += 1
    vehCallNext(uc, em)


def clearVEHState(em):
    print(f"[VEH] clearVEHState")
    em.veh_index        = 0
    em.veh_except_code  = 0
    em.veh_except_flags = 0
    em.veh_except_addr  = 0
    em.veh_exc_info     = None
    em.veh_p_record     = 0
    em.veh_p_context    = 0
    em.veh_p_ptrs       = 0



########################VCH############################

def dispatchVCHWithPackage(uc, em, p_record, p_context, p_ptrs):
    handlers = getattr(em, 'vehContinueHandlers', [])
    if not handlers:
        return False  # caller restores context

    em.vch_index     = 0
    em.vch_p_record  = p_record
    em.vch_p_context = p_context
    em.vch_p_ptrs    = p_ptrs

    vchCallNext(uc, em)
    return True


def dispatchVCH(uc, em, except_code: int, except_flags: int = 0,
                except_address: int = 0,
                exception_information: list = None):

    handlers = getattr(em, 'vehContinueHandlers', [])
    print(f"[VCH] dispatchVCH called")
    print(f"[VCH]   except_code    = 0x{except_code:08X}")
    print(f"[VCH]   except_flags   = 0x{except_flags:08X}")
    print(f"[VCH]   except_address = 0x{except_address:08X}")
    print(f"[VCH]   handler count  = {len(handlers)}")
    for i, hv in enumerate(handlers):
        h = HandlesDict.get(hv)
        fn = h.data["handlerFunc"] if h else 0
        print(f"[VCH]   handler[{i}] = handle=0x{hv:08X}  func=0x{fn:08X}")

    if not handlers:
        # Nothing to walk — caller restores context directly
        print("[VCH]   no VCH handlers — resuming execution directly")
        return False

    try:
        context = snapshotContext(uc, em.arch)
        context.Eip = except_address

        resume_esp = getattr(em, 'vch_resume_esp_override', None)
        if resume_esp is not None:
            print(f"[VCH]   applying vch_resume_esp_override: 0x{resume_esp:08X}")
            context.Esp = resume_esp
            em.vch_resume_esp_override = None
        em.vch_saved_esp = context.Esp

        p_record  = _seh_alloc(uc, C.sizeof(EXCEPTION_RECORD.EXCEPTION_RECORD32))
        p_context = _seh_alloc(uc, C.sizeof(CONTEXT.CONTEXT32))
        p_ptrs    = _seh_alloc(uc, C.sizeof(EXCEPTION_POINTERS.EXCEPTION_POINTERS32))

        print(f"[VCH]   alloc: p_record=0x{p_record:08X}  p_context=0x{p_context:08X}  p_ptrs=0x{p_ptrs:08X}")

        if not all([p_record, p_context, p_ptrs]):
            print("[VCH]   ERROR: allocation failed — aborting VCH dispatch")
            return False

        writeExceptionRecord(uc, p_record, em.arch,
                             exception_code        = except_code,
                             exception_flags       = except_flags,
                             exception_address     = except_address,
                             exception_record_ptr  = 0,
                             number_parameters     = len(exception_information)
                                                     if exception_information else 0,
                             exception_information = exception_information)
        uc.mem_write(p_context, bytes(context))
        writeExceptionPointers(uc, p_ptrs, em.arch, p_record, p_context)

        em.vch_index        = 0
        em.vch_except_code  = except_code
        em.vch_except_flags = except_flags
        em.vch_except_addr  = except_address
        em.vch_exc_info     = exception_information
        em.vch_p_record     = p_record
        em.vch_p_context    = p_context
        em.vch_p_ptrs       = p_ptrs

        print(f"[VCH]   state stored — calling vchCallNext (index=0)")
        return dispatchVCHWithPackage(uc, em, p_record, p_context, p_ptrs)

    except Exception as e:
        print(f"[VCH]   dispatchVCH EXCEPTION: {e}")
        print(traceback.format_exc())
        return False


def vchCallNext(uc, em):
    handlers = getattr(em, 'vehContinueHandlers', [])
    print(f"[VCH] vchCallNext: index={em.vch_index}  total_handlers={len(handlers)}")

    if em.vch_index >= len(handlers):
        print(f"[VCH]   exhausted all VCH handlers — resuming execution")
        context     = readContext(uc, em.vch_p_context, em.arch)
        restoreContext(uc, context, em.arch)
        clearVCHState(em)
        print(f"[VCH]   context restored — resuming execution")
        return

    hv = handlers[em.vch_index]
    h = HandlesDict.get(hv)
    if h is None:
        em.vch_index+=1
        return vchCallNext(uc,em)
    handler_va = h.data["handlerFunc"]
    esp = uc.reg_read(UC_X86_REG_ESP)
    print(f"[VCH]   calling handler[{em.vch_index}] = 0x{handler_va:08X}")
    print(f"[VCH]   current ESP = 0x{esp:08X}")
    print(f"[VCH]   pushing EXCEPTION_POINTERS* = 0x{em.vch_p_ptrs:08X}")
    print(f"[VCH]   pushing sentinel return addr = 0x{VCH_RETURN_ADDR:08X}")

    esp -= 4
    uc.mem_write(esp, em.vch_p_ptrs.to_bytes(4, 'little'))
    esp -= 4
    uc.mem_write(esp, VCH_RETURN_ADDR.to_bytes(4, 'little'))
    uc.reg_write(UC_X86_REG_ESP, esp)
    uc.reg_write(UC_X86_REG_EIP, handler_va)

    print(f"[VCH]   EIP set to 0x{handler_va:08X}  ESP set to 0x{esp:08X}")


def continueVCH(uc, em):
    ret_val = uc.reg_read(UC_X86_REG_EAX) & 0xFFFFFFFF

    if ret_val < 0: # FILTER_CONTINUE_EXECUTION
        record = readExceptionRecord(uc, em.vch_p_record, em.arch)
        ctx = readContext(uc, em.vch_p_context, em.arch)
        # EXCEPTION_NONCONTINUABLE — handler isn't allowed to resume
        if record.ExceptionFlags & 0x1:
            saved_esp = em.seh_saved_esp
            prev_pc   = em.vch_except_addr
            clearVCHState(em)
            raiseNoncontinuable(uc,em,prev_pc,saved_esp)
            return
        
        restoreContext(uc, ctx, em.arch)
        clearVCHState(em)
        return

    em.vch_index += 1
    vchCallNext(uc, em)


def clearVCHState(em):
    print(f"[VCH] clearVCHState")
    em.vch_index        = 0
    em.vch_except_code  = 0
    em.vch_except_flags = 0
    em.vch_except_addr  = 0
    em.vch_exc_info     = None
    em.vch_p_record     = 0
    em.vch_p_context    = 0
    em.vch_p_ptrs       = 0

########################SEH############################


def _dump_seh_frame(uc, frame: int):
    print(f"[DUMP] SEH frame @ 0x{frame:x}:")
    for offset in range(0, 0x20, 4):
        try:
            val = int.from_bytes(bytes(uc.mem_read(frame + offset, 4)), 'little')
            print(f"  +0x{offset:02x}: 0x{val:08x}")
        except Exception as e:
            print(f"  +0x{offset:02x}: <unreadable: {e}>")


def _get_eh3_va():
    global EH3_VA
    if EH3_VA is None:
        from .peInfo import findApi
        entry = findApi('_except_handler3')
        if entry:
            EH3_VA = entry['va']
    return EH3_VA

   

global EH4_VA
EH4_VA = None

def _get_eh4_va():
    global EH4_VA
    if EH4_VA is None:
        from .peInfo import findApi
        for name in ('_except_handler4', '_except_handler4_common'):
            entry = findApi(name)
            if entry:
                EH4_VA = entry['va']
                break
        
    return EH4_VA



global cached_security_cookie
global eh4cookieaddr
cached_security_cookie = None
eh4cookieaddr = None

def _get_security_cookie(uc, em) -> int:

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


def _decode_scope_ptr(raw: int, cookie: int):
    return (raw ^ cookie) & 0xFFFFFFFF


def _is_except_handler4(uc, handler_va: int, frame: int = 0, em=None) -> bool:
    eh4_va = _get_eh4_va()
    if not eh4_va:
        return False

    if handler_va == eh4_va:
        return True

    try:
        stub = bytes(uc.mem_read(handler_va, 6))
        if stub[0] == 0xFF and stub[1] == 0x25:
            iat_slot = int.from_bytes(stub[2:6], 'little')
            target   = int.from_bytes(bytes(uc.mem_read(iat_slot, 4)), 'little')
            if target == eh4_va:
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

            def _in_image(p: int) -> bool:
                return (0x10000 < p < 0x80000000
                        and not (0x10000000 <= p <= 0x20000000)
                        and _is_readable(uc, p, 12))

            raw_in_image = _in_image(raw_scope)
            if not raw_in_image and level_valid and ebp_valid:
                cookie  = _get_security_cookie(uc, em)
                decoded = _decode_scope_ptr(raw_scope, cookie)
                if cookie and _in_image(decoded):
                    return True
        except Exception as e:
            print(f"[EH4] structural check failed: {e}")

    return False


def _is_except_handler3(uc, handler_va: int, frame: int = 0, em=None) -> bool:
    eh3_va = _get_eh3_va()

    if eh3_va and handler_va == eh3_va:
        return True

    if eh3_va:
        try:
            stub = bytes(uc.mem_read(handler_va, 6))
            if stub[0] == 0xFF and stub[1] == 0x25:
                iat_slot = int.from_bytes(stub[2:6], 'little')
                target   = int.from_bytes(bytes(uc.mem_read(iat_slot, 4)), 'little')
                if target == eh3_va:
                    eh4_va = _get_eh4_va()
                    if eh4_va and target == eh4_va:
                        return False  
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

            def _in_image(p: int) -> bool:
                return (0x10000 < p < 0x80000000
                        and not (0x10000000 <= p <= 0x20000000)
                        and _is_readable(uc, p, 12))

            raw_in_image = _in_image(raw_scope)


            if raw_in_image and level_valid and ebp_valid:
                if em is not None:
                    cookie = _get_security_cookie(uc, em)
                    if cookie:
                        decoded = _decode_scope_ptr(raw_scope, cookie)
                        if _in_image(decoded) and decoded != raw_scope:
                            return False
                return True

        except Exception as e:
            print(f"[EH3] structural check failed: {e}")

    return False




def _eh4_validate_cookies(uc, em, scope_header: int, frame_pointer: int):
    cookie = _get_security_cookie(uc, em)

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

def _collect_finallys_in_frame(uc, em, frame: int,
                               start_level: int, stop_level: int):
    try:
        reg = readExceptionRegistration(uc, frame, em.arch)
    except Exception as e:
        print(f"[UNWIND] cannot read frame 0x{frame:x}: {e}")
        return []

    is_eh4 = _is_except_handler4(uc, reg.Handler, frame=frame, em=em)
    is_eh3 = (not is_eh4) and _is_except_handler3(uc, reg.Handler, frame=frame, em=em)
    if not (is_eh3 or is_eh4):
        return []

    try:
        raw_scope = int.from_bytes(bytes(uc.mem_read(frame + 0x08, 4)), 'little')
    except Exception as e:
        print(f"[UNWIND] cannot read scope ptr @ 0x{frame+8:x}: {e}")
        return []

    if is_eh4:
        cookie     = _get_security_cookie(uc, em)
        scope_base = _decode_scope_ptr(raw_scope, cookie) + 0x10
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

def _rtl_unwind_chain(uc, em,
                      target_frame: int,
                      p_exc_record:  int,
                      return_value:  int,
                      hook_esp:      int):
    from beast.beast.DLLs.emu_helpers.structures import getSEHChainHead, setSEHChainHead

    print(f"[UNWIND] _rtl_unwind_chain: target=0x{target_frame:x}  "
          f"return_value=0x{return_value:x}")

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

        is_eh4 = _is_except_handler4(uc, reg.Handler, frame=frame, em=em)
        is_eh3 = (not is_eh4) and _is_except_handler3(uc, reg.Handler, frame=frame, em=em)

        if is_eh3 or is_eh4:
            try:
                current_level = int.from_bytes(
                    bytes(uc.mem_read(frame + 0x0C, 4)), 'little')
            except Exception:
                current_level = 0xFFFFFFFF
            topmost = EH4_TOPMOST_TRY_LEVEL if is_eh4 else EH3_TOPMOST_TRY_LEVEL
            unwind_queue.extend(
                _collect_finallys_in_frame(uc, em, frame, current_level, topmost)
            )
        else:
            # Phase 2 TODO: notify with EXCEPTION_UNWINDING
            print(f"[UNWIND] skipping generic handler 0x{reg.Handler:x} "
                  f"at frame 0x{frame:x}")

        frame = reg.Next

    print(f"[UNWIND] {len(unwind_queue)} __finally block(s) queued")

    new_head = SEH_CHAIN_END_32 if target_frame == 0 else target_frame
    setSEHChainHead(uc, em.arch, new_head)
    print(f"[UNWIND] fs:[0] → 0x{new_head:x}")

    if not unwind_queue:
        uc.reg_write(UC_X86_REG_EAX, return_value & 0xFFFFFFFF)
        print(f"[UNWIND] complete (no finally blocks), EAX=0x{return_value:x}")
        return

    real_ret = int.from_bytes(bytes(uc.mem_read(hook_esp, 4)), 'little')
    print(f"[UNWIND] real return addr = 0x{real_ret:x}, "
          f"executing {len(unwind_queue)} finally block(s) first")

    em.seh_unwind_queue        = unwind_queue
    em.seh_unwind_ret_eax      = return_value & 0xFFFFFFFF
    em.seh_unwind_real_ret     = real_ret
    em.seh_unwind_continuation = None   

    _unwind_execute_next(uc, em)

def _unwind_execute_next(uc, em):
    from unicorn.x86_const import UC_X86_REG_EBP

    if not em.seh_unwind_queue:
        cont = getattr(em, 'seh_unwind_continuation', None)
        if cont is not None:
            print(f"[UNWIND] queue drained, firing continuation")
            em.seh_unwind_continuation = None
            em.seh_unwind_queue        = []
            em.seh_in_unwind_finally   = False
            cont(uc, em)
            return

        # Existing real_ret resume path (used by RtlUnwind).
        print(f"[UNWIND] queue drained, resuming at 0x{em.seh_unwind_real_ret:x}  "
              f"EAX=0x{em.seh_unwind_ret_eax:x}")
        uc.reg_write(UC_X86_REG_EAX, em.seh_unwind_ret_eax)
        uc.reg_write(UC_X86_REG_EIP, em.seh_unwind_real_ret)
        em.seh_unwind_queue      = []
        em.seh_unwind_real_ret   = 0
        em.seh_unwind_ret_eax    = 0
        em.seh_in_unwind_finally = False
        return

    saved_ebp, finally_addr = em.seh_unwind_queue.pop(0)
    print(f"[UNWIND] executing __finally @ 0x{finally_addr:x}  "
          f"ebp=0x{saved_ebp:x}  "
          f"remaining={len(em.seh_unwind_queue)}")

    esp = uc.reg_read(UC_X86_REG_ESP)
    esp -= 4
    uc.mem_write(esp, UNWIND_RETURN_ADDR.to_bytes(4, 'little'))
    uc.reg_write(UC_X86_REG_ESP, esp)
    uc.reg_write(UC_X86_REG_EBP, saved_ebp)
    uc.reg_write(UC_X86_REG_EIP, finally_addr)
    em.seh_in_unwind_finally = True


def continue_unwind(uc, em):
    em.seh_in_unwind_finally = False
    _unwind_execute_next(uc, em)



def _is_readable(uc, addr: int, size: int):
    try:
        uc.mem_read(addr, size)
        return True
    except:
        return False


def _seh_alloc(uc, size: int) -> int:
    try:
        from beast.beast.DLLs.emu_helpers.sim_values import emuSimVals
        PAGE_SIZE   = 0x1000
        mapped_size = (size + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1)
        address     = emuSimVals.availMem
        uc.mem_map(address, mapped_size)
        emuSimVals.availMem += mapped_size
        return address
    except Exception as e:
        print(f"[SEH] _seh_alloc failed for size {size}: {e}")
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

def dispatchSEHWithPackage(uc, em, p_record, p_context, p_pointers):
    """Dispatch SEH using an already-built exception package.

    The package (EXCEPTION_RECORD / CONTEXT / EXCEPTION_POINTERS) must
    already be written by the caller. Code/flags/address are read back
    out of the record so the same package can flow VEH → SEH → VCH
    without being reallocated.
    """
    if em.arch != 32:
        print("[SEH] 64-bit not yet implemented")
        return False

    try:
        global ongoingException
        ongoingException = True

        rec = readExceptionRecord(uc, p_record,  em.arch)
        ctx = readContext        (uc, p_context, em.arch)

        em.seh_exception_code = rec.ExceptionCode
        em.seh_except_flags   = rec.ExceptionFlags
        em.seh_prev_pc        = rec.ExceptionAddress

        # Optional pre-SEH ESP fixup — VEH fall-through sets this so SEH
        # dispatches on the same stack the exception was originally raised on.
        resume_esp = getattr(em, "esp_override", None)
        if resume_esp is not None:
            ctx.Esp = resume_esp
            uc.mem_write(p_context, bytes(ctx))   # keep package in sync
            em.seh_saved_esp = resume_esp
            em.esp_override = None
        else:
            em.seh_saved_esp = ctx.Esp

        em.seh_record_address  = p_record
        em.seh_context_address = p_context
        em.seh_ptrs_address    = p_pointers

        head = getSEHChainHead(uc, em.arch)

        if head == SEH_CHAIN_END_32 or head == 0:
            exc_info = (list(rec.ExceptionInformation[:rec.NumberParameters])
                        if rec.NumberParameters else None)
            return _dispatch_unhandled(uc, em, ctx,
                                       rec.ExceptionCode,
                                       rec.ExceptionAddress, rec.ExceptionFlags,
                                       exc_info)

        em.seh_current_frame = head
        reg = readExceptionRegistration(uc, head, em.arch)
        if _is_except_handler4(uc, reg.Handler, frame=head, em=em):
            handle_except_handler4(uc, em, head, p_record, p_pointers, p_context)
        elif _is_except_handler3(uc, reg.Handler, frame=head, em=em):
            handle_except_handler3(uc, em, head, p_record, p_pointers, p_context)
        else:
            _call_seh_handler(uc, em, reg.Handler, p_record, head, p_context)
        return True

    except Exception as e:
        print(f"[SEH] dispatchSEHWithPackage EXCEPTION: {e}")
        print(traceback.format_exc())
        return False

def dispatch_seh(uc, em, except_code: int, except_flags: int = 0,
                 except_address: int = 0,
                 exception_information: list = None):
    """Build a fresh exception package and dispatch via SEH.

    For callers that don't already have a package — e.g. continue_seh
    re-raising as STATUS_NONCONTINUABLE_EXCEPTION, or any entry point
    that bypasses VEH.
    """
    if em.arch != 32:
        print(f"[SEH] 64-bit not yet implemented (code=0x{except_code:x})")
        return False

    try:
        ctx = snapshotContext(uc, em.arch)

        p_record  = _seh_alloc(uc, C.sizeof(EXCEPTION_RECORD.EXCEPTION_RECORD32))
        p_context = _seh_alloc(uc, C.sizeof(CONTEXT.CONTEXT32))
        p_ptrs    = _seh_alloc(uc, C.sizeof(EXCEPTION_POINTERS.EXCEPTION_POINTERS32))

        if not all([p_record, p_context, p_ptrs]):
            print("[SEH] allocation failed")
            return False

        writeExceptionRecord(uc, p_record, em.arch,
                             exception_code        = except_code,
                             exception_flags       = except_flags,
                             exception_address     = except_address,
                             exception_record_ptr  = 0,
                             number_parameters     = len(exception_information)
                                                     if exception_information else 0,
                             exception_information = exception_information)
        uc.mem_write(p_context, bytes(ctx))
        writeExceptionPointers(uc, p_ptrs, em.arch, p_record, p_context)

        return dispatchSEHWithPackage(uc, em, p_record, p_context, p_ptrs)

    except Exception as e:
        print(f"[SEH] dispatch_seh EXCEPTION: {e}")
        print(traceback.format_exc())
        return False


def _call_seh_handler(uc, em, handler: int, p_record: int,
                      frame: int, p_context: int):
    esp = uc.reg_read(UC_X86_REG_ESP)

    def push(val):
        nonlocal esp
        esp -= 4
        uc.mem_write(esp, val.to_bytes(4, 'little'))

    push(0)              # dispatcher
    push(p_context)      # context*
    push(frame)          # frame (EXCEPTION_REGISTRATION*)
    push(p_record)       # record*
    push(SEH_RETURN_ADDR)  # return address → sentinel RET

    uc.reg_write(UC_X86_REG_ESP, esp)
    uc.reg_write(UC_X86_REG_EIP, handler)
    uc.reg_write(UC_X86_REG_EBX, 0xFFFFFFFF)  

    print(f"[SEH] → handler 0x{handler:x}  esp=0x{esp:x}")


# ============================================================
# _dispatch_unhandled
# ============================================================
def _dispatch_unhandled(uc, em, ctx, except_code: int,
                         except_address: int, except_flags: int,
                         exception_information: list = None) -> bool:
    if em.unhandled_exception_filter == 0:
        print("[SEH] no UnhandledExceptionFilter registered - stopping")
        return False

    print(f"[SEH] → UnhandledExceptionFilter at 0x{em.unhandled_exception_filter:x}")

    if em.seh_record_address == 0:
        p_record  = _seh_alloc(uc, C.sizeof(EXCEPTION_RECORD.EXCEPTION_RECORD32))
        p_context = _seh_alloc(uc, C.sizeof(CONTEXT.CONTEXT32))
        p_ptrs    = _seh_alloc(uc, C.sizeof(EXCEPTION_POINTERS.EXCEPTION_POINTERS32))

        if not all([p_record, p_context, p_ptrs]):
            print("[SEH] allocation failed in _dispatch_unhandled")
            return False

        em.seh_record_address  = p_record
        em.seh_context_address = p_context
        em.seh_ptrs_address    = p_ptrs

        writeExceptionRecord(uc, p_record, em.arch,
                             exception_code        = except_code,
                             exception_flags       = except_flags,
                             exception_address     = except_address,
                             exception_record_ptr  = 0,
                             number_parameters     = len(exception_information)
                                                     if exception_information else 0,
                             exception_information = exception_information)

        writeExceptionPointers(uc, p_ptrs, em.arch, p_record, em.seh_context_address)

    uc.mem_write(em.seh_context_address, bytes(ctx))
    em.seh_in_unhandled_filter = True
    esp = em.seh_saved_esp  

    def push(val):
        nonlocal esp
        esp -= 4
        uc.mem_write(esp, val.to_bytes(4, 'little'))

    push(em.seh_ptrs_address)
    push(SEH_RETURN_ADDR)

    uc.reg_write(UC_X86_REG_ESP, esp)
    uc.reg_write(UC_X86_REG_EIP, em.unhandled_exception_filter)
    uc.reg_write(UC_X86_REG_ESP, esp)
    uc.reg_write(UC_X86_REG_EIP, em.unhandled_exception_filter)
    return True


def continue_seh(uc, em):
    if em.arch != 32:
        print("[SEH] 64-bit continue_seh not yet implemented")
        return

    try:
        
        if em.seh_eh3_in_filter:
            _eh3_filter_returned(uc, em)
            return

        if em.seh_eh4_in_filter:
            _eh4_filter_returned(uc, em)
            return

        if getattr(em, 'seh_in_unhandled_filter', False):
            em.seh_in_unhandled_filter = False
            ret_val = uc.reg_read(UC_X86_REG_EAX) & 0xFFFFFFFF
            print(f"[SEH] UnhandledExceptionFilter returned 0x{ret_val:x}")

            if ret_val == 0xFFFFFFFF:  # EXCEPTION_CONTINUE_EXECUTION
                ctx = readContext(uc, em.seh_context_address, em.arch)
                rec = readExceptionRecord(uc, em.seh_record_address, em.arch)
                if rec.ExceptionFlags & 0x1:   
                    prev_pc = em.seh_prev_pc
                    saved_esp = em.seh_saved_esp
                    _clear_seh_state()
                    raiseNoncontinuable(uc,em,prev_pc,saved_esp)
                    return
                except_code           = em.seh_exception_code
                exception_flags       = em.seh_except_flags
                except_address        = ctx.Eip
                uc.mem_write(em.seh_context_address, bytes(ctx))
                _clear_seh_state(em)
                print(f"[SEH] handing off to VCH dispatch")
                dispatched = dispatchVCH(uc, em,
                                         except_code    = except_code,
                                         except_flags   = exception_flags,
                                         except_address = except_address)
                if not dispatched:
                    restoreContext(uc, ctx, em.arch)
                    print(f"[SEH] context restored — resuming execution")
                    print(f"[SEH] UEF: resuming at 0x{ctx.Eip:08x}")

            elif ret_val == 0x0:       # EXCEPTION_CONTINUE_SEARCH — nothing handled it
                print("[SEH] UEF: EXCEPTION_CONTINUE_SEARCH — no handler, stopping")
                _clear_seh_state(em)
                uc.emu_stop()

            else:                      # EXCEPTION_EXECUTE_HANDLER (1) — crash dialog / terminate
                print(f"[SEH] UEF: EXCEPTION_EXECUTE_HANDLER — terminating")
                _clear_seh_state(em)
                uc.emu_stop()
            return

        ret_val = uc.reg_read(UC_X86_REG_EAX)
        print(f"[SEH] continue_seh: ret_val=0x{ret_val:x}  "
              f"frame=0x{em.seh_current_frame:x}  "
              f"prev_pc=0x{em.seh_prev_pc:x}  "
              f"saved_esp=0x{em.seh_saved_esp:x}")

        if ret_val == DISP_CONTINUE_EXECUTION:
            print("[SEH] ExceptionContinueExecution")
            ctx = readContext(uc, em.seh_context_address, em.arch)
            rec = readExceptionRecord(uc, em.seh_record_address, em.arch)
            if rec.ExceptionFlags & 0x1:   
                prev_pc = em.seh_prev_pc
                saved_esp = em.seh_saved_esp
                _clear_seh_state(em)
                raiseNoncontinuable(uc,em,prev_pc,saved_esp)
                return
            except_code           = em.seh_exception_code
            exception_flags       = em.seh_except_flags
            except_address        = ctx.Eip
            uc.mem_write(em.seh_context_address, bytes(ctx))
            _clear_seh_state(em)
            print(f"[SEH] handing off to VCH dispatch")
            dispatched = dispatchVCH(uc, em,
                                     except_code    = except_code,
                                     except_flags   = exception_flags,
                                     except_address = except_address)
            if not dispatched:
                restoreContext(uc, ctx, em.arch)
                print(f"[SEH] context restored — resuming execution")

        elif ret_val == DISP_CONTINUE_SEARCH:
            reg        = readExceptionRegistration(uc, em.seh_current_frame, em.arch)
            next_frame = reg.Next

            if next_frame == SEH_CHAIN_END_32 or next_frame == 0:
                ctx = readContext(uc, em.seh_context_address, em.arch)
                _dispatch_unhandled(uc, em, ctx,
                                    em.seh_exception_code, em.seh_prev_pc, em.seh_except_flags)
            else:
                em.seh_current_frame = next_frame
                next_reg = readExceptionRegistration(uc, next_frame, em.arch)
                if _is_except_handler4(uc, next_reg.Handler, frame=next_frame,em=em):
                    handle_except_handler4(uc, em, next_frame, em.seh_record_address, 
                                           em.seh_ptrs_address, em.seh_context_address)
                elif _is_except_handler3(uc, next_reg.Handler, frame=next_frame, em=em):
                    handle_except_handler3(uc, em, next_frame, em.seh_record_address, 
                                           em.seh_ptrs_address, em.seh_context_address)
                else:
                    _call_seh_handler(uc, em, next_reg.Handler, em.seh_record_address,
                                      next_frame, em.seh_context_address)
        elif ret_val in (2, 3):
            disp_name = {2: 'DISP_NESTED_EXCEPTION',
                         3: 'DISP_COLLIDED_UNWIND'}[ret_val]
            reg        = readExceptionRegistration(uc, em.seh_current_frame, em.arch)
            next_frame = reg.Next
            if next_frame in (SEH_CHAIN_END_32, 0):
                ctx = readContext(uc, em.seh_context_address, em.arch)
                _dispatch_unhandled(uc, em, ctx, em.seh_exception_code, em.seh_prev_pc, em.seh_except_flags)
            else:
                em.seh_current_frame = next_frame
                next_reg = readExceptionRegistration(uc, next_frame, em.arch)
                if _is_except_handler4(uc, next_reg.Handler, frame=next_frame,em=em):
                    handle_except_handler4(uc, em, next_frame, em.seh_record_address,
                                           em.seh_ptrs_address, em.seh_context_address)
                elif _is_except_handler3(uc, next_reg.Handler, frame=next_frame, em=em):
                    handle_except_handler3(uc, em, next_frame, em.seh_record_address,
                                           em.seh_ptrs_address, em.seh_context_address)
                else:
                    _call_seh_handler(uc, em, next_reg.Handler, em.seh_record_address,
                                      next_frame, em.seh_context_address)

        else:
            print(f"[SEH] unexpected return value: 0x{ret_val:x} - stopping")
            _clear_seh_state(em)

    except Exception as e:
        print(f"[SEH] continue_seh EXCEPTION: {e}")
        print(traceback.format_exc())


def _clear_seh_state(em):
    em.seh_exception_code  = 0
    em.seh_context_address = 0
    em.seh_record_address  = 0
    em.seh_ptrs_address    = 0
    em.seh_current_frame   = 0
    em.seh_saved_esp       = 0
    em.seh_in_unhandled_filter = False
    global ongoingException
    ongoingException = False

def handle_except_handler3(uc, em, frame: int,
                            p_record: int, p_ptrs: int, p_context: int):
    try:
        raw_scope_ptr = bytes(uc.mem_read(frame + 0x08, 4))
        scope_ptr     = int.from_bytes(raw_scope_ptr, 'little')

        raw_try_level = bytes(uc.mem_read(frame + 0x0C, 4))
        try_level     = int.from_bytes(raw_try_level, 'little')

        saved_ebp = frame + 0x10

        if try_level == EH3_TOPMOST_TRY_LEVEL or scope_ptr == 0:
            _eh3_emit_continue_search(uc, em)
            return

        em.seh_eh3_frame      = frame
        em.seh_eh3_scope_ptr  = scope_ptr
        em.seh_eh3_saved_ebp  = saved_ebp
        em.seh_eh3_try_level  = try_level
        em.seh_eh3_p_ptrs     = p_ptrs
        em.seh_eh3_p_record   = p_record
        em.seh_eh3_entry_try_level = try_level
        em.seh_eh3_p_context  = p_context
        em.seh_eh3_in_filter  = False

        _eh3_try_scope(uc, em)

    except Exception as e:
        print(f"[EH3] handle_except_handler3 EXCEPTION: {e}")
        print(traceback.format_exc())



def _eh3_try_scope(uc, em):
    visited = set()

    while True:
        level = em.seh_eh3_try_level

        if level == EH3_TOPMOST_TRY_LEVEL:
            _eh3_emit_continue_search(uc, em)
            return

        if level in visited:
            _eh3_emit_continue_search(uc, em)
            return
        visited.add(level)

        entry = readScopeEntry(uc, em.seh_eh3_scope_ptr, level)

        if entry.FilterFunc == 0:
            em.seh_eh3_try_level = entry.EnclosingLevel & 0xFFFFFFFF
            continue

        saved_ebp = em.seh_eh3_saved_ebp
        slot_addr = (saved_ebp - 0x14) & 0xFFFFFFFF
        try:
            uc.mem_write(slot_addr, em.seh_eh3_p_ptrs.to_bytes(4, 'little'))
        except Exception as e:
            print(f"[EH3] WARNING: could not write p_ptrs slot: {e}")

        esp = uc.reg_read(UC_X86_REG_ESP)
        esp -= 4
        uc.mem_write(esp, SEH_RETURN_ADDR.to_bytes(4, 'little'))
        uc.reg_write(UC_X86_REG_ESP, esp)

        from unicorn.x86_const import UC_X86_REG_EBP
        uc.reg_write(UC_X86_REG_EBP, saved_ebp)
        uc.reg_write(UC_X86_REG_EIP, entry.FilterFunc)

        em.seh_eh3_in_filter = True

        try:
            p_ptrs_val   = int.from_bytes(bytes(uc.mem_read(slot_addr,    4)), 'little')
            p_record_val = int.from_bytes(bytes(uc.mem_read(p_ptrs_val,   4)), 'little')
            exc_code_val = int.from_bytes(bytes(uc.mem_read(p_record_val, 4)), 'little')
        except Exception as e:
            print(f"[EH3] chain read failed: {e}")
        return


def _eh3_filter_returned(uc, em):
    em.seh_eh3_in_filter = False
    filter_result = uc.reg_read(UC_X86_REG_EAX)
    level         = em.seh_eh3_try_level
    entry         = readScopeEntry(uc, em.seh_eh3_scope_ptr, level)


    if filter_result > 0: #FILTER_EXECUTE_HANDLER
        _eh3_accept_handler(uc, em, entry)

    elif filter_result == 0: #FILTER_CONTINUE_SEARCH
        em.seh_eh3_try_level = entry.EnclosingLevel & 0xFFFFFFFF
        _eh3_try_scope(uc, em)

    else:
        ctx     = readContext(uc, em.seh_eh3_p_context, em.arch)
        except_code    = em.seh_exception_code
        except_address = ctx.Eip
        except_flags   = em.seh_except_flags
        uc.mem_write(em.seh_eh3_p_context, bytes(ctx))
        print(f"[EH3] handing off to VCH dispatch")
        rec = readExceptionRecord(uc, em.seh_eh3_p_record, em.arch)
        if rec.ExceptionFlags & 0x1:   
            prev_pc = em.seh_prev_pc
            saved_esp = em.seh_saved_esp
            _clear_eh3_state(em)
            raiseNoncontinuable(uc,em,prev_pc,saved_esp)
            return
        _clear_eh3_state(em)
        _clear_seh_state(em)
        dispatched = dispatchVCH(uc, em,
                                 except_code    = except_code,
                                 except_flags   = except_flags,
                                 except_address = except_address)
        if not dispatched:
            restoreContext(uc, ctx, em.arch)
            print(f"[EH3] context restored — resuming execution")

def _eh3_accept_handler(uc, em, entry):
    """Filter returned EXECUTE_HANDLER.
    Run global+local unwind, then transfer to __except body.
    """
    frame           = em.seh_eh3_frame
    saved_ebp       = em.seh_eh3_saved_ebp
    handler_addr    = entry.HandlerFunc
    enclosing_level = entry.EnclosingLevel & 0xFFFFFFFF
    entry_level     = em.seh_eh3_entry_try_level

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

        is_eh4_f = _is_except_handler4(uc, reg_f.Handler, frame=f, em=em)
        is_eh3_f = (not is_eh4_f) and _is_except_handler3(uc, reg_f.Handler, frame=f, em=em)
        if is_eh3_f or is_eh4_f:
            try:
                lvl = int.from_bytes(bytes(uc.mem_read(f + 0x0C, 4)), 'little')
            except Exception:
                lvl = 0xFFFFFFFF
            topmost = EH4_TOPMOST_TRY_LEVEL if is_eh4_f else EH3_TOPMOST_TRY_LEVEL
            unwind_queue.extend(_collect_finallys_in_frame(uc, em, f, lvl, topmost))
        f = reg_f.Next

    # (2) Local unwind: within the handling frame, from the level we were
    #     at when the exception fired down to (not including) enclosing_level.
    unwind_queue.extend(
        _collect_finallys_in_frame(uc, em, frame, entry_level, enclosing_level)
    )

    # --- Update SEH chain head to the handling frame ---------------------
    setSEHChainHead(uc, em.arch, frame)
    print(f"[EH3] fs:[0] → 0x{frame:x}")

    # --- Continuation: capture by closure BEFORE clearing state ----------
    def _jump_to_except_body(uc, em):
        # Restore TryLevel to the enclosing scope — the __except body
        # executes at that nesting depth.
        uc.mem_write(frame + 0x0C, enclosing_level.to_bytes(4, 'little'))
        uc.reg_write(UC_X86_REG_EBP, saved_ebp)
        uc.reg_write(UC_X86_REG_ESP, frame + 0x18)
        uc.reg_write(UC_X86_REG_EIP, handler_addr)
        print(f"[EH3] entered __except body @ 0x{handler_addr:x}")

    _clear_eh3_state(em)
    _clear_seh_state(em)

    if not unwind_queue:
        _jump_to_except_body(uc, em)
        return

    em.seh_unwind_queue        = unwind_queue
    em.seh_unwind_continuation = _jump_to_except_body
    em.seh_unwind_real_ret     = 0
    em.seh_unwind_ret_eax      = 0
    print(f"[EH3] queued {len(unwind_queue)} __finally block(s) before handler")
    _unwind_execute_next(uc, em)


def _eh3_emit_continue_search(uc, em):
    _clear_eh3_state(em)
    uc.reg_write(UC_X86_REG_EAX, DISP_CONTINUE_SEARCH)
    esp = uc.reg_read(UC_X86_REG_ESP)
    esp -= 4
    uc.mem_write(esp, SEH_RETURN_ADDR.to_bytes(4, 'little'))
    uc.reg_write(UC_X86_REG_ESP, esp)
    uc.reg_write(UC_X86_REG_EIP, SEH_RETURN_ADDR)


def _clear_eh3_state(em):
    em.seh_eh3_frame           = 0
    em.seh_eh3_scope_ptr       = 0
    em.seh_eh3_saved_ebp       = 0
    em.seh_eh3_try_level       = 0
    em.seh_eh3_entry_try_level = 0    
    em.seh_eh3_p_ptrs          = 0
    em.seh_eh3_p_record        = 0
    em.seh_eh3_p_context       = 0
    em.seh_eh3_in_filter       = False



def handle_except_handler4(uc, em, frame: int,
                            p_record: int, p_ptrs: int, p_context: int):
    try:
        raw_scope_ptr = int.from_bytes(bytes(uc.mem_read(frame + 0x08, 4)), 'little')
        try_level     = int.from_bytes(bytes(uc.mem_read(frame + 0x0C, 4)), 'little')
        saved_ebp = frame + 0x10

        cookie    = _get_security_cookie(uc, em)
        scope_ptr = _decode_scope_ptr(raw_scope_ptr, cookie)

        scope_entries_base = scope_ptr + 0x10


        if try_level == EH4_TOPMOST_TRY_LEVEL or scope_ptr == 0:
            print("[EH4] TryLevel == -1 or no scope table → CONTINUE_SEARCH")
            _eh4_emit_continue_search(uc, em)
            return

        
        scope_header = scope_ptr 
        if not _eh4_validate_cookies(uc, em, scope_header, saved_ebp):
            print("[EH4] cookie validation failed at entry → CONTINUE_SEARCH")
            _eh4_emit_continue_search(uc, em)
            return

        em.seh_eh4_frame          = frame
        em.seh_eh4_scope_ptr      = scope_entries_base
        em.seh_eh4_scope_header   = scope_header   
        em.seh_eh4_saved_ebp      = saved_ebp
        em.seh_eh4_try_level      = try_level
        em.seh_eh4_p_ptrs         = p_ptrs
        em.seh_eh4_entry_try_level = try_level
        em.seh_eh4_p_record       = p_record
        em.seh_eh4_p_context      = p_context
        em.seh_eh4_in_filter      = False

        _eh4_try_scope(uc, em)

    except Exception as e:
        print(f"[EH4] handle_except_handler4 EXCEPTION: {e}")
        print(traceback.format_exc())


def _eh4_try_scope(uc, em):
    visited = set()

    while True:
        level = em.seh_eh4_try_level

        if level == EH4_TOPMOST_TRY_LEVEL:
            _eh4_emit_continue_search(uc, em)
            return

        if level in visited:
            _eh4_emit_continue_search(uc, em)
            return
        visited.add(level)

        entry = readScopeEntry(uc, em.seh_eh4_scope_ptr, level)

        if entry.FilterFunc == 0:
            em.seh_eh4_try_level = entry.EnclosingLevel & 0xFFFFFFFF
            continue

        saved_ebp = em.seh_eh4_saved_ebp
        slot_addr = (saved_ebp - 0x14) & 0xFFFFFFFF
        try:
            uc.mem_write(slot_addr, em.seh_eh4_p_ptrs.to_bytes(4, 'little'))
        except Exception as e:
            print(f"[EH4] WARNING: could not write p_ptrs slot: {e}")

        esp = uc.reg_read(UC_X86_REG_ESP)
        esp -= 4
        uc.mem_write(esp, SEH_RETURN_ADDR.to_bytes(4, 'little'))
        uc.reg_write(UC_X86_REG_ESP, esp)

        from unicorn.x86_const import UC_X86_REG_EBP
        uc.reg_write(UC_X86_REG_EBP, saved_ebp)
        uc.reg_write(UC_X86_REG_EIP, entry.FilterFunc)

        em.seh_eh4_in_filter = True


        try:
            p_ptrs_val   = int.from_bytes(bytes(uc.mem_read(slot_addr,    4)), 'little')
            p_record_val = int.from_bytes(bytes(uc.mem_read(p_ptrs_val,   4)), 'little')
            exc_code_val = int.from_bytes(bytes(uc.mem_read(p_record_val, 4)), 'little')
        except Exception as e:
            print(f"[EH4] chain read failed: {e}")
        return

def _eh4_accept_handler(uc, em, entry):
    """Filter returned EXECUTE_HANDLER.
    Validate cookies, run global+local unwind, then transfer to __except body.
    """
    frame           = em.seh_eh4_frame
    saved_ebp       = em.seh_eh4_saved_ebp
    handler_addr    = entry.HandlerFunc
    enclosing_level = entry.EnclosingLevel & 0xFFFFFFFF
    entry_level     = em.seh_eh4_entry_try_level
    scope_header    = getattr(em, 'seh_eh4_scope_header',
                              em.seh_eh4_scope_ptr - 0x10)

    # Cookie check (preserved from old inline path)
    if not _eh4_validate_cookies(uc, em, scope_header, saved_ebp):
        print("[EH4] cookie validation failed in accept_handler → CONTINUE_SEARCH")
        _eh4_emit_continue_search(uc, em)
        return

    # Stored ESP for the handler body (preserved from old inline path)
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

        is_eh4_f = _is_except_handler4(uc, reg_f.Handler, frame=f, em=em)
        is_eh3_f = (not is_eh4_f) and _is_except_handler3(uc, reg_f.Handler, frame=f, em=em)
        if is_eh3_f or is_eh4_f:
            try:
                lvl = int.from_bytes(bytes(uc.mem_read(f + 0x0C, 4)), 'little')
            except Exception:
                lvl = 0xFFFFFFFF
            topmost = EH4_TOPMOST_TRY_LEVEL if is_eh4_f else EH3_TOPMOST_TRY_LEVEL
            unwind_queue.extend(_collect_finallys_in_frame(uc, em, f, lvl, topmost))
        f = reg_f.Next

    unwind_queue.extend(
        _collect_finallys_in_frame(uc, em, frame, entry_level, enclosing_level)
    )

    setSEHChainHead(uc, em.arch, frame)
    print(f"[EH4] fs:[0] → 0x{frame:x}")

    def _jump_to_except_body(uc, em):
        uc.mem_write(frame + 0x0C, enclosing_level.to_bytes(4, 'little'))
        uc.reg_write(UC_X86_REG_EBP, saved_ebp)
        uc.reg_write(UC_X86_REG_ESP, stored_esp)
        uc.reg_write(UC_X86_REG_EIP, handler_addr)
        print(f"[EH4] entered __except body @ 0x{handler_addr:x}")

    _clear_eh4_state(em)
    _clear_seh_state(em)

    if not unwind_queue:
        _jump_to_except_body(uc, em)
        return

    em.seh_unwind_queue        = unwind_queue
    em.seh_unwind_continuation = _jump_to_except_body
    em.seh_unwind_real_ret     = 0
    em.seh_unwind_ret_eax      = 0
    print(f"[EH4] queued {len(unwind_queue)} __finally block(s) before handler")
    _unwind_execute_next(uc, em)

def _eh4_filter_returned(uc, em):
    em.seh_eh4_in_filter = False
    filter_result = uc.reg_read(UC_X86_REG_EAX)
    level         = em.seh_eh4_try_level
    entry         = readScopeEntry(uc, em.seh_eh4_scope_ptr, level)


    if filter_result > 0: #execute handler
        _eh4_accept_handler(uc, em, entry)

    elif filter_result == 0: #continue search
        em.seh_eh4_try_level = entry.EnclosingLevel & 0xFFFFFFFF
        _eh4_try_scope(uc, em)

    else: #continue execution
        ctx     = readContext(uc, em.seh_eh4_p_context, em.arch)
        except_code    = em.seh_exception_code
        except_address = ctx.Eip
        except_flags   = em.seh_except_flags
        uc.mem_write(em.seh_eh4_p_context, bytes(ctx))
        rec = readExceptionRecord(uc, em.seh_eh4_p_record, em.arch)
        if rec.ExceptionFlags & 0x1:   
            prev_pc = em.seh_prev_pc
            saved_esp = em.seh_saved_esp
            _clear_eh4_state(em)
            raiseNoncontinuable(uc,em,prev_pc,saved_esp)
            return
        _clear_eh4_state(em)
        _clear_seh_state(em)
        print(f"[EH4] handing off to VCH dispatch")
        dispatched = dispatchVCH(uc, em,
                                 except_code    = except_code,
                                 except_flags   = except_flags,
                                 except_address = except_address)
        if not dispatched:
            restoreContext(uc, ctx, em.arch)
            print(f"[EH4] context restored — resuming execution")


def _eh4_emit_continue_search(uc, em):
    _clear_eh4_state(em)
    uc.reg_write(UC_X86_REG_EAX, DISP_CONTINUE_SEARCH)
    esp = uc.reg_read(UC_X86_REG_ESP)
    esp -= 4
    uc.mem_write(esp, SEH_RETURN_ADDR.to_bytes(4, 'little'))
    uc.reg_write(UC_X86_REG_ESP, esp)
    uc.reg_write(UC_X86_REG_EIP, SEH_RETURN_ADDR)


def _clear_eh4_state(em):
    em.seh_eh4_frame        = 0
    em.seh_eh4_scope_ptr    = 0
    em.seh_eh4_scope_header = 0   
    em.seh_eh4_saved_ebp    = 0
    em.seh_eh4_try_level    = 0
    em.seh_eh4_p_ptrs       = 0
    em.seh_eh4_p_record     = 0
    em.seh_eh4_entry_try_level = 0
    em.seh_eh4_p_context    = 0
    em.seh_eh4_in_filter    = False


def hook_interrupt(uc, intnum, user_data):
    """UC_HOOK_INTR callback - handles INT3, INT2D, single step."""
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
        uc.emu_stop()
        return

    else:
        print(f"[SEH] unhandled interrupt: 0x{intnum:x}")


def raiseNoncontinuable(uc, em, prev_pc, saved_esp):
    em.esp_override = saved_esp
    dispatchVEH(uc, em,
                except_code    = STATUS_NONCONTINUABLE_EXCEPTION,
                except_flags   = 0x10,  # EXCEPTION_NESTED_EXCEPTION
                except_address = prev_pc)



#Possibly worth supporting in the future in place of this system
# #KiUserExceptionDispatcher (entry point from kernel)
# KiUserApcDispatcher, KiUserCallbackDispatcher (related dispatch entry points the kernel also uses)
# RtlDispatchException
# RtlRaiseException, RtlRaiseStatus
# RtlUnwind (x86), RtlUnwindEx (x64/ARM64)
# RtlVirtualUnwind, RtlLookupFunctionEntry, RtlpLookupDynamicFunctionEntry
# RtlAddFunctionTable, RtlDeleteFunctionTable, RtlInstallFunctionTableCallback, RtlGrowFunctionTable — needed for JIT support
# RtlAddVectoredExceptionHandler, RtlRemoveVectoredExceptionHandler, RtlAddVectoredContinueHandler, RtlRemoveVectoredContinueHandler
# RtlpCallVectoredHandlers (or RtlCallVectoredExceptionHandlers / RtlCallVectoredContinueHandlers)
# RtlpExecuteHandlerForException, RtlpExecuteHandlerForUnwind (the asm thunks — small but tricky)
# RtlEncodePointer, RtlDecodePointer (and the process cookie at PEB->ProcessCookie)
# RtlCaptureContext, RtlRestoreContext
# RtlGuardCheckLongJumpTarget and the CFG bitmap if you're modeling Windows 10+ binaries that use guarded longjmp inside __except