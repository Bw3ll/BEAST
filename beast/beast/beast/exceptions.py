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

global ongoingException
ongoingException = False

SEH_RETURN_ADDR               = 0x00DEAD00
UNWIND_RETURN_ADDR            = 0x00DEAD10
VEH_RETURN_ADDR               = 0x00DEAD20
VCH_RETURN_ADDR               = 0x00DEAD30
EXCEPTION_CONTINUE_EXECUTION  = 0
EXCEPTION_CONTINUE_SEARCH     = 1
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
                 exception_information: list = None):

    handlers = getattr(em, 'vehHandlers', [])
    print(f"[VEH] dispatchVEH called")
    print(f"[VEH]   except_code    = 0x{except_code:08X}")
    print(f"[VEH]   except_flags   = 0x{except_flags:08X}")
    print(f"[VEH]   except_address = 0x{except_address:08X}")
    print(f"[VEH]   handler count  = {len(handlers)}")
    for i, h in enumerate(handlers):
        print(f"[VEH]   handler[{i}]     = 0x{h:08X}")

    if not handlers:
        print("[VEH]   no VEH handlers — falling through to SEH")
        return dispatch_seh(uc, em, except_code, except_flags, except_address, exception_information)

    try:
        context = snapshotContext(uc, em.arch)
        context.Eip = except_address
        print(f"[VEH]   context snapshot: EIP=0x{context.Eip:08X}  ESP=0x{context.Esp:08X}")

        resume_esp = getattr(em, 'seh_resume_esp_override', None)
        if resume_esp is not None:
            print(f"[VEH]   applying seh_resume_esp_override: 0x{resume_esp:08X}")
            context.Esp = resume_esp
            em.seh_resume_esp_override = None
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
        print(f"[VEH]   exhausted all VEH handlers — falling through to SEH")

        # Save everything we need BEFORE clearVEHState zeros it out
        except_code           = getattr(em, 'veh_except_code',  0)
        except_flags          = getattr(em, 'veh_except_flags', 0)
        except_address        = getattr(em, 'veh_except_addr',  0)
        exception_information = getattr(em, 'veh_exc_info',     None)
        saved_esp             = getattr(em, 'seh_saved_esp',    None)

        print(f"[VEH]   SEH fallthrough: code=0x{except_code:08X}  addr=0x{except_address:08X}  esp=0x{saved_esp:08X}")

        clearVEHState(em)

        # Restore saved ESP so SEH dispatches with the right stack
        if saved_esp is not None:
            em.seh_resume_esp_override = saved_esp

        dispatch_seh(uc, em,
                     except_code           = except_code,
                     except_flags          = except_flags,
                     except_address        = except_address,
                     exception_information = exception_information)
        return

    handler_va = handlers[em.veh_index]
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

    # -1 == 0xFFFFFFFF == EXCEPTION_CONTINUE_EXECUTION
    if ret_val == 0xFFFFFFFF:
        print(f"[VEH]   handler returned EXCEPTION_CONTINUE_EXECUTION (-1)")

        context     = readContext(uc, em.veh_p_context, em.arch)
        context.Esp = em.seh_saved_esp

        if em.veh_except_code == STATUS_BREAKPOINT:
            try:
                instr = bytes(uc.mem_read(em.veh_except_addr, 2))
            except Exception as e:
                print(f"[VEH]   WARNING: could not read instruction bytes at 0x{em.veh_except_addr:08X}: {e}")
                instr = b''

            advance = 2 if instr == b'\xcd\x2d' else 1
            new_eip = em.veh_except_addr + advance
            print(f"[VEH]   BREAKPOINT: instr bytes={instr.hex()}  advancing EIP by {advance}")
            context.Eip = new_eip

        elif em.veh_except_code == STATUS_SINGLE_STEP:
            context.Eip = em.veh_except_addr
        else:
            context.Eip = em.veh_except_addr
        uc.mem_write(em.veh_p_context, bytes(context))

        except_code           = em.veh_except_code
        except_flags          = em.veh_except_flags
        except_address        = context.Eip          
        exception_information = em.veh_exc_info
        saved_esp             = context.Esp

        clearVEHState(em)
        print(f"[VEH]   handing off to VCH dispatch")

        dispatched = dispatchVCH(uc, em,
                                 except_code           = except_code,
                                 except_flags          = except_flags,
                                 except_address        = except_address,
                                 exception_information = exception_information)
        if not dispatched:
            restoreContext(uc, context, em.arch)
            print(f"[VEH]   context restored — resuming execution")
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

def dispatchVCH(uc, em, except_code: int, except_flags: int = 0,
                except_address: int = 0,
                exception_information: list = None):

    handlers = getattr(em, 'vehContinueHandlers', [])
    print(f"[VCH] dispatchVCH called")
    print(f"[VCH]   except_code    = 0x{except_code:08X}")
    print(f"[VCH]   except_flags   = 0x{except_flags:08X}")
    print(f"[VCH]   except_address = 0x{except_address:08X}")
    print(f"[VCH]   handler count  = {len(handlers)}")
    for i, h in enumerate(handlers):
        print(f"[VCH]   handler[{i}]     = 0x{h:08X}")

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
        vchCallNext(uc, em)
        return True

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
        context.Esp = em.vch_saved_esp
        restoreContext(uc, context, em.arch)
        clearVCHState(em)
        print(f"[VCH]   context restored — resuming execution")
        return

    handler_va = handlers[em.vch_index]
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
    ret_val = uc.reg_read(UC_X86_REG_EAX)
    print(f"[VCH] continueVCH: EAX=0x{ret_val:08X} ({ret_val})")
    print(f"[VCH]   vch_index={em.vch_index}  except_code=0x{em.vch_except_code:08X}  except_addr=0x{em.vch_except_addr:08X}")

    if ret_val == 0xFFFFFFFF:
        # EXCEPTION_CONTINUE_EXECUTION — stop walking the list early, resume now
        print(f"[VCH]   handler returned EXCEPTION_CONTINUE_EXECUTION — stopping VCH walk")
        context     = readContext(uc, em.vch_p_context, em.arch)
        context.Esp = em.vch_saved_esp
        restoreContext(uc, context, em.arch)
        clearVCHState(em)
        print(f"[VCH]   context restored — resuming execution")
        return

    # EXCEPTION_CONTINUE_SEARCH (0 or anything else) — advance to next handler
    print(f"[VCH]   handler returned EXCEPTION_CONTINUE_SEARCH — advancing to next handler")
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



def handle_except_handler4(uc, em, frame: int,
                            p_record: int, p_ptrs: int, p_context: int):
    try:
        raw_scope_ptr = int.from_bytes(bytes(uc.mem_read(frame + 0x08, 4)), 'little')
        try_level     = int.from_bytes(bytes(uc.mem_read(frame + 0x0C, 4)), 'little')
        saved_ebp = frame + 0x10

        cookie    = _get_security_cookie(uc, em)
        scope_ptr = _decode_scope_ptr(raw_scope_ptr, cookie)

        scope_entries_base = scope_ptr + 0x10


        if try_level == EH3_TOPMOST_TRY_LEVEL or scope_ptr == 0:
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
        em.seh_eh4_p_record       = p_record
        em.seh_eh4_p_context      = p_context
        em.seh_eh4_in_filter      = False

        _eh4_try_scope(uc, em)

    except Exception as e:
        print(f"[EH4] handle_except_handler4 EXCEPTION: {e}")
        print(traceback.format_exc())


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
                raw_scope = int.from_bytes(bytes(uc.mem_read(frame + 0x08, 4)), 'little')
                try_level = int.from_bytes(bytes(uc.mem_read(frame + 0x0C, 4)), 'little')

                saved_ebp = frame + 0x10

                if is_eh4:
                    cookie     = _get_security_cookie(uc, em)
                    scope_base = _decode_scope_ptr(raw_scope, cookie) + 0x10
                else:
                    scope_base = raw_scope

                level = try_level
                while is_eh3 and (level != EH3_TOPMOST_TRY_LEVEL):
                    entry = readScopeEntry(uc, scope_base, level)
                    if entry.FilterFunc == 0 and entry.HandlerFunc != 0:
                        tag = 'EH4' if is_eh4 else 'EH3'
                        print(f"[UNWIND] [{tag}] __finally @ 0x{entry.HandlerFunc:x}  "
                              f"frame=0x{frame:x}  level={level}")
                        unwind_queue.append((saved_ebp, entry.HandlerFunc))
                    level = entry.EnclosingLevel & 0xFFFFFFFF
                while is_eh4 and (level != EH4_TOPMOST_TRY_LEVEL):
                    entry = readScopeEntry(uc, scope_base, level)
                    if entry.FilterFunc == 0 and entry.HandlerFunc != 0:
                        tag = 'EH4' if is_eh4 else 'EH3'
                        print(f"[UNWIND] [{tag}] __finally @ 0x{entry.HandlerFunc:x}  "
                              f"frame=0x{frame:x}  level={level}")
                        unwind_queue.append((saved_ebp, entry.HandlerFunc))
                    level = entry.EnclosingLevel & 0xFFFFFFF

            except Exception as e:
                print(f"[UNWIND] scope scan failed for frame 0x{frame:x}: {e}")
        else:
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

    em.seh_unwind_queue    = unwind_queue
    em.seh_unwind_ret_eax  = return_value & 0xFFFFFFFF
    em.seh_unwind_real_ret = real_ret

    _unwind_execute_next(uc, em)

def _unwind_execute_next(uc, em):
    from unicorn.x86_const import UC_X86_REG_EBP

    if not em.seh_unwind_queue:
        print(f"[UNWIND] queue drained, resuming at 0x{em.seh_unwind_real_ret:x}  "
              f"EAX=0x{em.seh_unwind_ret_eax:x}")
        uc.reg_write(UC_X86_REG_EAX, em.seh_unwind_ret_eax)
        uc.reg_write(UC_X86_REG_EIP, em.seh_unwind_real_ret)
        em.seh_unwind_queue    = []
        em.seh_unwind_real_ret = 0
        em.seh_unwind_ret_eax  = 0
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



def dispatch_seh(uc, em, except_code: int, except_flags: int=0, except_address: int = 0,
                 exception_information: list = None) -> bool:
    
    if em.arch != 32:
        print(f"[SEH] 64-bit not yet implemented (code=0x{except_code:x})")
        return False

    try:
        global ongoingException
        ongoingException = True

        em.seh_exception_code = except_code
        em.seh_prev_pc        = except_address  # EIP of faulting instruction
        em.seh_except_flags   = except_flags
        ctx = snapshotContext(uc, em.arch)
        ctx.Eip = except_address
        resume_esp = getattr(em, "seh_resume_esp_override", None)
        if resume_esp is not None:
            ctx.Esp = resume_esp
            em.seh_saved_esp = resume_esp
            em.seh_resume_esp_override = None
        else:
            em.seh_saved_esp = ctx.Esp
        

        head = getSEHChainHead(uc, em.arch)

        if head == SEH_CHAIN_END_32 or head == 0:
            return _dispatch_unhandled(uc, em, ctx, except_code,
                                       except_address, exception_information)

        p_record  = _seh_alloc(uc, C.sizeof(EXCEPTION_RECORD.EXCEPTION_RECORD32))
        p_context = _seh_alloc(uc, C.sizeof(CONTEXT.CONTEXT32))
        p_ptrs    = _seh_alloc(uc, C.sizeof(EXCEPTION_POINTERS.EXCEPTION_POINTERS32))

        if not all([p_record, p_context, p_ptrs]):
            print("[SEH] allocation failed")
            return False

        em.seh_record_address  = p_record
        em.seh_context_address = p_context
        em.seh_ptrs_address    = p_ptrs
        em.seh_current_frame   = head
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

        # ── 6. Read first handler and redirect EIP ────────────────────────────
        reg = readExceptionRegistration(uc, head, em.arch)
        if _is_except_handler4(uc, reg.Handler, frame=head,em=em):
            handle_except_handler4(uc, em, head, p_record, p_ptrs, p_context)
        elif _is_except_handler3(uc, reg.Handler, frame=head, em=em):
            handle_except_handler3(uc, em, head, p_record, p_ptrs, p_context)
        else:
            _call_seh_handler(uc, em, reg.Handler, p_record, head, p_context)
        return True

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
                         except_address: int,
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
                             exception_flags       = 0,
                             exception_address     = except_address,
                             exception_record_ptr  = 0,
                             number_parameters     = len(exception_information)
                                                     if exception_information else 0,
                             exception_information = exception_information)

        writeExceptionPointers(uc, p_ptrs, em.arch, p_record, em.seh_context_address)

    uc.mem_write(em.seh_context_address, bytes(ctx))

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
    em.unhandled_exception_filter = 0  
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

        ret_val = uc.reg_read(UC_X86_REG_EAX)
        print(f"[SEH] continue_seh: ret_val=0x{ret_val:x}  "
              f"frame=0x{em.seh_current_frame:x}  "
              f"prev_pc=0x{em.seh_prev_pc:x}  "
              f"saved_esp=0x{em.seh_saved_esp:x}")

        if ret_val == EXCEPTION_CONTINUE_EXECUTION or ret_val == 0xFFFFFFFF:
            print("[SEH] ExceptionContinueExecution")
            ctx = readContext(uc, em.seh_context_address, em.arch)
            rec = readExceptionRecord(uc, em.seh_record_address, em.arch)
            if rec.ExceptionFlags & 0x1:   
                dispatch_seh(uc, em,
                             except_code    = STATUS_NONCONTINUABLE_EXCEPTION,
                             except_flags   = em.seh_except_flags,
                             except_address = em.seh_prev_pc)
                return
            if em.seh_exception_code == STATUS_BREAKPOINT:
                try:
                    instr = bytes(uc.mem_read(em.seh_prev_pc, 2))
                except:
                    instr = b''

                if instr == b'\xcd\x2d':
                    ctx.Eip = em.seh_prev_pc + 2
                else:
                    # INT3 - 1 byte
                    ctx.Eip = em.seh_prev_pc + 1
            elif em.seh_exception_code == STATUS_SINGLE_STEP:
                ctx.Eip = em.seh_prev_pc   
            else:
                ctx.Eip = em.seh_prev_pc
            ctx.Esp = em.seh_saved_esp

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

        elif ret_val == EXCEPTION_CONTINUE_SEARCH:
            reg        = readExceptionRegistration(uc, em.seh_current_frame, em.arch)
            next_frame = reg.Next

            if next_frame == SEH_CHAIN_END_32 or next_frame == 0:
                ctx = readContext(uc, em.seh_context_address, em.arch)
                ctx.Esp = em.seh_saved_esp
                _dispatch_unhandled(uc, em, ctx,
                                    em.seh_exception_code, em.seh_prev_pc)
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
            disp_name = {2: 'ExceptionNestedException',
                         3: 'ExceptionCollidedUnwind'}[ret_val]
            reg        = readExceptionRegistration(uc, em.seh_current_frame, em.arch)
            next_frame = reg.Next
            if next_frame in (SEH_CHAIN_END_32, 0):
                ctx = readContext(uc, em.seh_context_address, em.arch)
                ctx.Esp = em.seh_saved_esp
                _dispatch_unhandled(uc, em, ctx, em.seh_exception_code, em.seh_prev_pc)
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


    if filter_result == 1:
        from unicorn.x86_const import UC_X86_REG_EBP
        uc.reg_write(UC_X86_REG_EBP, em.seh_eh3_saved_ebp)
        uc.reg_write(UC_X86_REG_ESP, em.seh_eh3_frame + 0x18)
        uc.reg_write(UC_X86_REG_EIP, entry.HandlerFunc)
        _clear_eh3_state(em)
        _clear_seh_state(em)

    elif filter_result == 0:
        em.seh_eh3_try_level = entry.EnclosingLevel & 0xFFFFFFFF
        _eh3_try_scope(uc, em)

    else:
        ctx     = readContext(uc, em.seh_eh3_p_context, em.arch)
        ctx.Esp = em.seh_saved_esp
        if em.seh_exception_code == STATUS_BREAKPOINT:
            try:
                instr = bytes(uc.mem_read(em.seh_prev_pc, 2))
            except:
                instr = b''
            if instr == b'\xcd\x2d':
                ctx.Eip = em.seh_prev_pc + 2
            else:
                ctx.Eip = em.seh_prev_pc + 1
        else:
            ctx.Eip = em.seh_prev_pc
        except_code    = em.seh_exception_code
        except_address = ctx.Eip
        uc.mem_write(em.seh_eh3_p_context, bytes(ctx))
        _clear_eh3_state(em)
        _clear_seh_state(em)
        print(f"[EH3] handing off to VCH dispatch")
        dispatched = dispatchVCH(uc, em,
                                 except_code    = except_code,
                                 except_flags   = em.seh_except_flags,
                                 except_address = except_address)
        if not dispatched:
            restoreContext(uc, ctx, em.arch)
            print(f"[EH3] context restored — resuming execution")


def _eh3_emit_continue_search(uc, em):
    _clear_eh3_state(em)
    uc.reg_write(UC_X86_REG_EAX, EXCEPTION_CONTINUE_SEARCH)
    esp = uc.reg_read(UC_X86_REG_ESP)
    esp -= 4
    uc.mem_write(esp, SEH_RETURN_ADDR.to_bytes(4, 'little'))
    uc.reg_write(UC_X86_REG_ESP, esp)
    uc.reg_write(UC_X86_REG_EIP, SEH_RETURN_ADDR)


def _clear_eh3_state(em):
    em.seh_eh3_frame     = 0
    em.seh_eh3_scope_ptr = 0
    em.seh_eh3_saved_ebp = 0
    em.seh_eh3_try_level = 0
    em.seh_eh3_p_ptrs    = 0
    em.seh_eh3_p_record  = 0
    em.seh_eh3_p_context = 0
    em.seh_eh3_in_filter = False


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


def _eh4_filter_returned(uc, em):
    em.seh_eh4_in_filter = False
    filter_result = uc.reg_read(UC_X86_REG_EAX)
    level         = em.seh_eh4_try_level
    entry         = readScopeEntry(uc, em.seh_eh4_scope_ptr, level)


    if filter_result == 1:
        saved_ebp    = em.seh_eh4_saved_ebp
        handler_addr = entry.HandlerFunc
        frame        = em.seh_eh4_frame

        scope_header = getattr(em, 'seh_eh4_scope_header', em.seh_eh4_scope_ptr - 0x10)
        if not _eh4_validate_cookies(uc, em, scope_header, saved_ebp):
            _eh4_emit_continue_search(uc, em)
            return

        ebp_minus_18 = (saved_ebp - 0x18) & 0xFFFFFFFF
        stored_esp = int.from_bytes(bytes(uc.mem_read(ebp_minus_18, 4)), 'little')
        for off in range(-0x20, 0x04, 4):
            addr = (saved_ebp + off) & 0xFFFFFFFF
            val = int.from_bytes(bytes(uc.mem_read(addr, 4)), 'little')

        enclosing = entry.EnclosingLevel & 0xFFFFFFFF
        uc.mem_write(frame + 0x0C, enclosing.to_bytes(4, 'little'))

        uc.reg_write(UC_X86_REG_EBP, saved_ebp)
        uc.reg_write(UC_X86_REG_ESP, stored_esp)
        uc.reg_write(UC_X86_REG_EIP, handler_addr)
        _clear_eh4_state(em)
        _clear_seh_state(em)

    elif filter_result == 0:
        em.seh_eh4_try_level = entry.EnclosingLevel & 0xFFFFFFFF
        _eh4_try_scope(uc, em)

    else:
        ctx     = readContext(uc, em.seh_eh4_p_context, em.arch)
        ctx.Esp = em.seh_saved_esp
        if em.seh_exception_code == STATUS_BREAKPOINT:
            try:
                instr = bytes(uc.mem_read(em.seh_prev_pc, 2))
            except:
                instr = b''
            if instr == b'\xcd\x2d':
                ctx.Eip = em.seh_prev_pc + 2   # INT 2D = 2 bytes
            else:
                ctx.Eip = em.seh_prev_pc + 1   # INT3 = 1 byte
        else:
            ctx.Eip = em.seh_prev_pc
        except_code    = em.seh_exception_code
        except_address = ctx.Eip
        uc.mem_write(em.seh_eh4_p_context, bytes(ctx))
        _clear_eh4_state(em)
        _clear_seh_state(em)
        print(f"[EH4] handing off to VCH dispatch")
        dispatched = dispatchVCH(uc, em,
                                 except_code    = except_code,
                                 except_flags   = em.seh_except_flags,
                                 except_address = except_address)
        if not dispatched:
            restoreContext(uc, ctx, em.arch)
            print(f"[EH4] context restored — resuming execution")


def _eh4_emit_continue_search(uc, em):
    _clear_eh4_state(em)
    uc.reg_write(UC_X86_REG_EAX, EXCEPTION_CONTINUE_SEARCH)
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
                     except_address = eip - 1)

    elif intnum == 0x2d:
        dispatchVEH(uc, em,
                     except_code    = STATUS_BREAKPOINT,
                     except_address = eip - 2)

    elif intnum == 1:
        eflags = uc.reg_read(UC_X86_REG_EFLAGS)
        eflags &= ~0x100
        uc.reg_write(UC_X86_REG_EFLAGS, eflags)
        dispatchVEH(uc, em,
                     except_code    = STATUS_SINGLE_STEP,
                     except_address = eip)

    elif intnum == 0x29:
        from unicorn.x86_const import UC_X86_REG_ECX
        ecx = uc.reg_read(UC_X86_REG_ECX)
        print(f"[SEH] __fastfail: code=0x{ecx:x} - ignoring")
        cookie = _get_security_cookie(uc, em)
        print(f"[SEH] current cookie value: {cookie}")

    else:
        print(f"[SEH] unhandled interrupt: 0x{intnum:x}")