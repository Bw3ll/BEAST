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

# ============================================================
# SEH constants
# ============================================================
SEH_RETURN_ADDR               = 0x00DEAD00
EXCEPTION_CONTINUE_EXECUTION  = 0
EXCEPTION_CONTINUE_SEARCH     = 1
SEH_CHAIN_END_32              = 0xFFFFFFFF

# Exception codes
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

STATUS_FLOAT_OVERFLOW         = 0XC0000091
STATUS_INTEGER_OVERFLOW       = 0XC0000095
STATUS_FLOAT_UNDERFLOW        = 0XC0000093
STATUS_STACK_OVERFLOW         = 0xC00000FD

EH3_TOPMOST_TRY_LEVEL = 0xFFFFFFFF  # -1
EH4_TOPMOST_TRY_LEVEL = 0xFFFFFFFE  # -2
EH4_NO_GS_COOKIE      = 0xFFFFFFFE  # -2

global EH3_VA 
EH3_VA = None 

def _dump_seh_frame(uc, frame: int):
    """Dump raw bytes of an EXCEPTION_REGISTRATION frame to understand its layout."""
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
            print("Entry:", entry)
            EH3_VA = entry['va']
    print(hex(EH3_VA))
    return EH3_VA

UNWIND_RETURN_ADDR = 0x00DEAD10   # distinct from SEH_RETURN_ADDR (0x00DEAD00)

# ============================================================
# _except_handler4 VA cache  (mirrors EH3_VA pattern)
# ============================================================
global EH4_VA
EH4_VA = None

def _get_eh4_va():
    global EH4_VA
    if EH4_VA is None:
        from .peInfo import findApi
        for name in ('_except_handler4', '_except_handler4_common'):
            entry = findApi(name)
            if entry:
                print(f"[EH4] found {name}:", entry)
                EH4_VA = entry['va']
                break
    if EH4_VA:
        print(f"[EH4] VA=0x{EH4_VA:x}")
        
    return EH4_VA


# ============================================================
# __security_cookie  (used by /GS to encode scope table ptrs)
# ============================================================
global cached_security_cookie
global eh4cookieaddr
cached_security_cookie = None
eh4cookieaddr = None

def _get_security_cookie(uc, em) -> int:
    """
    Read __security_cookie from the emulated PE image and cache it.
    Returns 0 on failure (identity XOR → no scope-table decoding needed).

    The address in eh4cookieaddr is set by extract_cookie_from_load_config()
    early in the PE loading process.
    """
    global cached_security_cookie, eh4cookieaddr
    print(f"[GS] eh4cookieaddr={eh4cookieaddr}")
    if eh4cookieaddr is not None and eh4cookieaddr != 0:
        try:
            if em.arch == 32:
                data = bytes(uc.mem_read(eh4cookieaddr, 4))
                cached_security_cookie = struct.unpack("<I", data)[0]
            else:
                data = bytes(uc.mem_read(eh4cookieaddr, 8))
                cached_security_cookie = struct.unpack("<Q", data)[0]
            print(f"[GS] Security cookie @ 0x{eh4cookieaddr:x} = 0x{cached_security_cookie:x}")
            return cached_security_cookie
        except Exception as e:
            print(f"[GS] Failed to read security cookie @ 0x{eh4cookieaddr:x}: {e}")

    print("[GS] WARNING: __security_cookie not found — scope-table XOR decode disabled")
    cached_security_cookie = 0
    return 0


def _decode_scope_ptr(raw: int, cookie: int) -> int:
    """Undo the /GS XOR applied to the scope-table pointer."""
    return (raw ^ cookie) & 0xFFFFFFFF


# ============================================================
# _is_except_handler4
# ============================================================
def _is_except_handler4(uc, handler_va: int, frame: int = 0, em=None) -> bool:
    eh4_va = _get_eh4_va()
    if not eh4_va:
        return False

    # Strategy 1: direct VA match
    if handler_va == eh4_va:
        return True

    # Strategy 2: JMP [mem] thunk  (FF 25 xx xx xx xx)
    try:
        stub = bytes(uc.mem_read(handler_va, 6))
        if stub[0] == 0xFF and stub[1] == 0x25:
            iat_slot = int.from_bytes(stub[2:6], 'little')
            target   = int.from_bytes(bytes(uc.mem_read(iat_slot, 4)), 'little')
            if target == eh4_va:
                return True
    except Exception:
        pass

    # Strategy 3: structural — raw scope ptr is XOR-encoded (not in image),
    # but cookie-decoded ptr IS in image → this is EH4, not EH3.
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
                    print(f"[EH4] structural (cookie-decoded) @ 0x{frame:x}: "
                          f"raw=0x{raw_scope:x} → decoded=0x{decoded:x}  "
                          f"level=0x{try_level:x}  ebp=0x{saved_ebp:x}")
                    return True
        except Exception as e:
            print(f"[EH4] structural check failed: {e}")

    return False


# ============================================================
# Updated _is_except_handler3  (drop-in replacement)
# — adds `em` param so Strategy 3 can try cookie-decoded pointer
# ============================================================
def _is_except_handler3(uc, handler_va: int, frame: int = 0, em=None) -> bool:
    eh3_va = _get_eh3_va()

    # Strategy 1: direct VA match
    if eh3_va and handler_va == eh3_va:
        return True

    # Strategy 2: JMP [mem] thunk  (FF 25 xx xx xx xx)
    if eh3_va:
        try:
            stub = bytes(uc.mem_read(handler_va, 6))
            if stub[0] == 0xFF and stub[1] == 0x25:
                iat_slot = int.from_bytes(stub[2:6], 'little')
                target   = int.from_bytes(bytes(uc.mem_read(iat_slot, 4)), 'little')
                if target == eh3_va:
                    # Make sure it's not also the EH4 VA
                    eh4_va = _get_eh4_va()
                    if eh4_va and target == eh4_va:
                        return False  # EH4 takes priority
                    return True
        except Exception:
            pass

    # Strategy 3: structural — try raw pointer, then cookie-decoded pointer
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

            print(f"[EH3] structural @ 0x{frame:x}: "
                  f"raw=0x{raw_scope:x}({raw_in_image})  "
                  f"level=0x{try_level:x}({level_valid})  "
                  f"ebp=0x{saved_ebp:x}({ebp_valid})")

            # Only claim EH3 if the raw (undecoded) pointer is valid.
            # If raw fails but cookie-decoded succeeds, that's EH4 — don't steal it.
            if raw_in_image and level_valid and ebp_valid:
                # Before claiming EH3, verify this isn't actually EH4
                # by checking if raw XOR cookie also lands in image (would be double-valid → ambiguous)
                # In that case, defer to EH4 detection
                if em is not None:
                    cookie = _get_security_cookie(uc, em)
                    if cookie:
                        decoded = _decode_scope_ptr(raw_scope, cookie)
                        if _in_image(decoded) and decoded != raw_scope:
                            print(f"[EH3] structural ambiguous — raw and decoded both valid, deferring to EH4")
                            return False
                return True

        except Exception as e:
            print(f"[EH3] structural check failed: {e}")

    return False



def handle_except_handler4(uc, em, frame: int,
                            p_record: int, p_ptrs: int, p_context: int):
    """
    EH4 scope-table memory layout (scope_ptr points at decoded base):
        scope_ptr + 0x00   GSCookieOffset       (DWORD, signed; -2 = no GS check)
        scope_ptr + 0x04   GSCookieXOROffset     (DWORD, signed)
        scope_ptr + 0x08   EHCookieOffset        (DWORD, signed)
        scope_ptr + 0x0C   EHCookieXOROffset     (DWORD, signed)
        scope_ptr + 0x10   ScopeRecord[0]        (EnclosingLevel, FilterFunc, HandlerFunc)
        scope_ptr + 0x1C   ScopeRecord[1]        ...

    Frame layout (frame = SubRecord address = fs:[0] = EBP - 0x10):
        frame + 0x00  = Next  (old fs:[0])
        frame + 0x04  = Handler
        frame + 0x08  = EncodedScopeTable  (raw XOR'd scope ptr)
        frame + 0x0C  = TryLevel
        frame + 0x10  = EBP of the protected function  ← address arithmetic only
    """
    try:
        raw_scope_ptr = int.from_bytes(bytes(uc.mem_read(frame + 0x08, 4)), 'little')
        try_level     = int.from_bytes(bytes(uc.mem_read(frame + 0x0C, 4)), 'little')

        # Same fix as EH3: frame + 0x10 IS the EBP value, not an address to
        # dereference.  mem_read here gives the caller's pushed EBP, which is
        # wrong and causes filter/handler invocations with a misaligned frame.
        saved_ebp = frame + 0x10

        cookie    = _get_security_cookie(uc, em)
        scope_ptr = _decode_scope_ptr(raw_scope_ptr, cookie)

        # Scope entries begin after the 16-byte cookie header.
        scope_entries_base = scope_ptr + 0x10

        print(f"[EH4] frame=0x{frame:x}  raw_scope=0x{raw_scope_ptr:x}  "
              f"cookie=0x{cookie:x}  scope_ptr=0x{scope_ptr:x}  "
              f"entries_base=0x{scope_entries_base:x}  "
              f"try_level=0x{try_level:x}  saved_ebp=0x{saved_ebp:x}")

        if try_level == EH3_TOPMOST_TRY_LEVEL or scope_ptr == 0:
            print("[EH4] TryLevel == -1 or no scope table → CONTINUE_SEARCH")
            _eh4_emit_continue_search(uc, em)
            return

        # Fix 5: validate cookies before scanning scope table
        scope_header = scope_ptr  # cookie header is at the decoded scope_ptr base
        if not _eh4_validate_cookies(uc, em, scope_header, saved_ebp):
            print("[EH4] cookie validation failed at entry → CONTINUE_SEARCH")
            _eh4_emit_continue_search(uc, em)
            return

        em.seh_eh4_frame          = frame
        em.seh_eh4_scope_ptr      = scope_entries_base
        em.seh_eh4_scope_header   = scope_header   # stash for re-validation on accept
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


# ============================================================
# Fix 5: EH4 cookie validation helper
# ============================================================
def _eh4_validate_cookies(uc, em, scope_header: int, frame_pointer: int) -> bool:
    """
    Validate GS and EH cookies as real _except_handler4 does.

    For each cookie:
        stored_value = *(frame_pointer + offset)
        decoded      = stored_value ^ (frame_pointer + xor_offset)   # XOR with ADDRESS
        if decoded != __security_cookie → fail

    GSCookieOffset == -2 means no GS frame cookie for this function; skip it.
    """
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

        print(f"[EH4-COOKIE] scope_header=0x{scope_header:x}  "
              f"frame_pointer=0x{frame_pointer:x}  "
              f"gs_off={gs_off}  gs_xoff={gs_xoff}  "
              f"eh_off={eh_off}  eh_xoff={eh_xoff}  "
              f"expected_cookie=0x{cookie:x}")

        # ── GS cookie check (skip when gs_off == -2) ──────────────────────────
        if gs_off != -2:
            gs_slot     = (frame_pointer + gs_off)  & 0xFFFFFFFF
            gs_xor_addr = (frame_pointer + gs_xoff) & 0xFFFFFFFF
            gs_val      = rd_u32(gs_slot)
            gs_decoded  = (gs_val ^ gs_xor_addr) & 0xFFFFFFFF
            print(f"[EH4-COOKIE] GS: slot=0x{gs_slot:x}  stored=0x{gs_val:x}  "
                  f"xor_addr=0x{gs_xor_addr:x}  decoded=0x{gs_decoded:x}")
            if gs_decoded != cookie:
                print(f"[EH4-COOKIE] GS mismatch: got=0x{gs_decoded:x} expected=0x{cookie:x}")
                return False
        else:
            print("[EH4-COOKIE] GS cookie offset == -2 → skipping GS check")

        # ── EH cookie check ───────────────────────────────────────────────────
        eh_slot     = (frame_pointer + eh_off)  & 0xFFFFFFFF
        eh_xor_addr = (frame_pointer + eh_xoff) & 0xFFFFFFFF
        eh_val      = rd_u32(eh_slot)
        eh_decoded  = (eh_val ^ eh_xor_addr) & 0xFFFFFFFF
        print(f"[EH4-COOKIE] EH: slot=0x{eh_slot:x}  stored=0x{eh_val:x}  "
              f"xor_addr=0x{eh_xor_addr:x}  decoded=0x{eh_decoded:x}")
        if eh_decoded != cookie:
            print(f"[EH4-COOKIE] EH mismatch: got=0x{eh_decoded:x} expected=0x{cookie:x}")
            return False

        print("[EH4-COOKIE] all cookies valid")
        return True

    except Exception as e:
        print(f"[EH4-COOKIE] validation error: {e}")
        return False


# ============================================================
# RtlUnwind chain walker
# ============================================================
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

                # Same fix: saved_ebp is the EBP value of the protected frame,
                # computed by address arithmetic.  Not a memory read.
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


# ─────────────────────────────────────────────────────────────
# Unwind queue execution helpers
# ─────────────────────────────────────────────────────────────
def _unwind_execute_next(uc, em):
    """Pop and execute the next __finally block, or restore caller when done."""
    from unicorn.x86_const import UC_X86_REG_EBP

    if not em.seh_unwind_queue:
        # All blocks done — jump to real return address with correct EAX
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

    # Push UNWIND_RETURN_ADDR so we regain control when the block returns
    esp = uc.reg_read(UC_X86_REG_ESP)
    esp -= 4
    uc.mem_write(esp, UNWIND_RETURN_ADDR.to_bytes(4, 'little'))
    uc.reg_write(UC_X86_REG_ESP, esp)
    uc.reg_write(UC_X86_REG_EBP, saved_ebp)
    uc.reg_write(UC_X86_REG_EIP, finally_addr)
    em.seh_in_unwind_finally = True


def continue_unwind(uc, em):
    """
    Called by the emulation loop when EIP == UNWIND_RETURN_ADDR.
    Advances to the next __finally block or restores the caller.
    """
    em.seh_in_unwind_finally = False
    print("[UNWIND] __finally returned")
    _unwind_execute_next(uc, em)



def _is_readable(uc, addr: int, size: int) -> bool:
    """Quick probe: returns True if [addr, addr+size) is mapped and readable."""
    try:
        uc.mem_read(addr, size)
        return True
    except:
        return False


# ============================================================
# SEH memory allocation helper
# ============================================================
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
    """Map both sentinel bytes. Safe to call multiple times."""
    for addr, label in ((SEH_RETURN_ADDR,    'SEH sentinel'),
                        (UNWIND_RETURN_ADDR, 'unwind sentinel')):
        try:
            mu.mem_read(addr, 1)
            print(f"[SEH] {label} already mapped at 0x{addr:x}")
        except:
            try:
                mu.mem_write(addr, b'\xC3')
                print(f"[SEH] {label} written at 0x{addr:x}")
            except Exception as e:
                print(f"[SEH] failed to initialize {label}: {e}")


# ============ #
# dispatch_seh #
# ============ #
def dispatch_seh(uc, em, except_code: int, except_flags: int=0, except_address: int = 0,
                 exception_information: list = None) -> bool:
    
    if em.arch != 32:
        print(f"[SEH] 64-bit not yet implemented (code=0x{except_code:x})")
        return False

    try:
        global ongoingException
        ongoingException = True
        print(f"[SEH] dispatch_seh: code=0x{except_code:x} addr=0x{except_address:x}")

        # ── 1. Record exception info ──────────────────────────────────────────
        em.seh_exception_code = except_code
        em.seh_prev_pc        = except_address  # EIP of faulting instruction

        # ── 2. Snapshot registers NOW before touching stack ───────────────────
        #       This captures the true pre-exception ESP/EIP
        ctx = snapshotContext(uc, em.arch)
        # For INT3: Unicorn's EIP in hook_interrupt already points past the
        # instruction, so we correct the snapshot EIP to the faulting address
        ctx.Eip = except_address
        resume_esp = getattr(em, "seh_resume_esp_override", None)
        if resume_esp is not None:
            ctx.Esp = resume_esp
            em.seh_saved_esp = resume_esp
            em.seh_resume_esp_override = None
        else:
            # Save original ESP separately so we can always restore it correctly
            em.seh_saved_esp = ctx.Esp
        

        # ── 3. Read SEH chain head from fs:[0] ────────────────────────────────
        head = getSEHChainHead(uc, em.arch)
        print(f"[SEH] chain head: 0x{head:x}")

        if head == SEH_CHAIN_END_32 or head == 0:
            print("[SEH] chain empty - trying UnhandledExceptionFilter")
            return _dispatch_unhandled(uc, em, ctx, except_code,
                                       except_address, exception_information)

        # ── 4. Allocate structures ────────────────────────────────────────────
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
        print("[SEH] Exception Flags:", except_flags)
        # ── 5. Write structures ───────────────────────────────────────────────
        writeExceptionRecord(uc, p_record, em.arch,
                             exception_code        = except_code,
                             exception_flags       = except_flags,
                             exception_address     = except_address,
                             exception_record_ptr  = 0,
                             number_parameters     = len(exception_information)
                                                     if exception_information else 0,
                             exception_information = exception_information)

        # Write the pre-exception context (with corrected EIP)
        uc.mem_write(p_context, bytes(ctx))
        writeExceptionPointers(uc, p_ptrs, em.arch, p_record, p_context)

        # ── 6. Read first handler and redirect EIP ────────────────────────────
        reg = readExceptionRegistration(uc, head, em.arch)
        _dump_seh_frame(uc, head)
        print(f"[SEH] first handler: 0x{reg.Handler:x}  next: 0x{reg.Next:x}")
        if _is_except_handler4(uc, reg.Handler, frame=head,em=em):
            print(f"[SEH] detected _except_handler4 at frame 0x{head:x}")
            handle_except_handler4(uc, em, head, p_record, p_ptrs, p_context)
        elif _is_except_handler3(uc, reg.Handler, frame=head, em=em):
            print(f"[SEH] detected _except_handler3 at frame 0x{head:x}")
            handle_except_handler3(uc, em, head, p_record, p_ptrs, p_context)
        else:
            _call_seh_handler(uc, em, reg.Handler, p_record, head, p_context)
        return True

    except Exception as e:
        print(f"[SEH] dispatch_seh EXCEPTION: {e}")
        print(traceback.format_exc())
        return False


# ============================================================
# _call_seh_handler
# ============================================================
def _call_seh_handler(uc, em, handler: int, p_record: int,
                      frame: int, p_context: int):
    """
    Push handler args onto the stack and redirect EIP.
    Handler signature (cdecl):
        EXCEPTION_DISPOSITION handler(
            EXCEPTION_RECORD* record,   +0x04
            void*             frame,    +0x08
            CONTEXT*          context,  +0x0C
            void*             dispatcher +0x10
        )
    Stack on entry to handler (top to bottom):
        [ESP+00] = SEH_RETURN_ADDR  (sentinel return)
        [ESP+04] = p_record
        [ESP+08] = frame
        [ESP+0C] = p_context
        [ESP+10] = 0 (dispatcher)
    """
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
    uc.reg_write(UC_X86_REG_EBX, 0xFFFFFFFF)  # matches Windows behavior

    print(f"[SEH] → handler 0x{handler:x}  esp=0x{esp:x}")


# ============================================================
# _dispatch_unhandled
# ============================================================
def _dispatch_unhandled(uc, em, ctx, except_code: int,
                         except_address: int,
                         exception_information: list = None) -> bool:
    """
    Call UnhandledExceptionFilter(EXCEPTION_POINTERS*).
    ctx is the pre-exception CONTEXT (already corrected EIP, original ESP).
    """
    if em.unhandled_exception_filter == 0:
        print("[SEH] no UnhandledExceptionFilter registered - stopping")
        return False

    print(f"[SEH] → UnhandledExceptionFilter at 0x{em.unhandled_exception_filter:x}")

    # Allocate structures if not already done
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

    # Always write a fresh context with the correct pre-exception state
    uc.mem_write(em.seh_context_address, bytes(ctx))

    # Push EXCEPTION_POINTERS* and sentinel return address
    esp = em.seh_saved_esp  # ← not uc.reg_read(UC_X86_REG_ESP)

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
    em.unhandled_exception_filter = 0  # consumed
    return True


# ============================================================
# continue_seh
# Called when EIP hits SEH_RETURN_ADDR sentinel
# ============================================================
def continue_seh(uc, em):
    """
    Called when an SEH handler returns via the sentinel.
    Reads EAX and either resumes execution or walks to next handler.
    """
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
            # ── Restore pre-exception state and resume ────────────────────────
            print("[SEH] ExceptionContinueExecution")
            ctx = readContext(uc, em.seh_context_address, em.arch)
            rec = readExceptionRecord(uc, em.seh_record_address, em.arch)
            if rec.ExceptionFlags & 0x1:   # EXCEPTION_NONCONTINUABLE
                dispatch_seh(uc, em,
                             except_code    = STATUS_NONCONTINUABLE_EXCEPTION,
                             except_flags   = 0,
                             except_address = em.seh_prev_pc)
                return

            # EIP in the context was set to the faulting instruction address.
            # For INT3 we need to advance past it (+1). For all other exceptions
            # the context EIP is already where we want to resume.
            if em.seh_exception_code == STATUS_BREAKPOINT:
                try:
                    instr = bytes(uc.mem_read(em.seh_prev_pc, 2))
                except:
                    instr = b''

                if instr == b'\xcd\x2d':
                    # INT2D - 2 bytes + Windows skips 1 extra byte after it
                    #Note: Should add one extra if being debugged
                    ctx.Eip = em.seh_prev_pc + 2
                else:
                    # INT3 - 1 byte
                    ctx.Eip = em.seh_prev_pc + 1
            elif em.seh_exception_code == STATUS_SINGLE_STEP:
                ctx.Eip = em.seh_prev_pc   # TF already cleared, resume same spot
            else:
                ctx.Eip = em.seh_prev_pc

            # Always restore ESP to what it was before we touched it
            ctx.Esp = em.seh_saved_esp

            print(f"[SEH] restoring: EIP=0x{ctx.Eip:x}  ESP=0x{ctx.Esp:x}")
            restoreContext(uc, ctx, em.arch)

            # Signal the emulation loop to restart from the restored EIP
            em.seh_prev_pc = ctx.Eip
            _clear_seh_state(em)

        elif ret_val == EXCEPTION_CONTINUE_SEARCH:
            # ── Walk to next frame ────────────────────────────────────────────
            print("[SEH] ExceptionContinueSearch - walking chain")
            reg        = readExceptionRegistration(uc, em.seh_current_frame, em.arch)
            next_frame = reg.Next

            if next_frame == SEH_CHAIN_END_32 or next_frame == 0:
                print("[SEH] chain exhausted - trying UnhandledExceptionFilter")
                # Reconstruct the pre-exception context for the filter
                ctx = readContext(uc, em.seh_context_address, em.arch)
                ctx.Esp = em.seh_saved_esp
                _dispatch_unhandled(uc, em, ctx,
                                    em.seh_exception_code, em.seh_prev_pc)
            else:
                em.seh_current_frame = next_frame
                next_reg = readExceptionRegistration(uc, next_frame, em.arch)
                print(f"[SEH] next handler: 0x{next_reg.Handler:x}  "
                      f"next: 0x{next_reg.Next:x}")
                if _is_except_handler4(uc, next_reg.Handler, frame=next_frame,em=em):
                    print(f"[SEH] detected _except_handler4 at frame 0x{next_frame:x}")
                    handle_except_handler4(uc, em, next_frame, em.seh_record_address, 
                                           em.seh_ptrs_address, em.seh_context_address)
                elif _is_except_handler3(uc, next_reg.Handler, frame=next_frame, em=em):
                    print(f"[SEH] detected _except_handler3 at frame 0x{next_frame:x}")
                    handle_except_handler3(uc, em, next_frame, em.seh_record_address, 
                                           em.seh_ptrs_address, em.seh_context_address)
                else:
                    _call_seh_handler(uc, em, next_reg.Handler, em.seh_record_address,
                                      next_frame, em.seh_context_address)
        elif ret_val in (2, 3):
            # ExceptionNestedException / ExceptionCollidedUnwind
            # Rare in user-mode malware; safe to treat as CONTINUE_SEARCH.
            disp_name = {2: 'ExceptionNestedException',
                         3: 'ExceptionCollidedUnwind'}[ret_val]
            print(f"[SEH] {disp_name} (0x{ret_val:x}) → treating as CONTINUE_SEARCH")
            reg        = readExceptionRegistration(uc, em.seh_current_frame, em.arch)
            next_frame = reg.Next
            if next_frame in (SEH_CHAIN_END_32, 0):
                print("[SEH] chain exhausted after nested/collided")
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


# ============================================================
# _clear_seh_state
# ============================================================
def _clear_seh_state(em):
    """Reset all SEH tracking fields after exception is fully handled."""
    em.seh_exception_code  = 0
    em.seh_context_address = 0
    em.seh_record_address  = 0
    em.seh_ptrs_address    = 0
    em.seh_current_frame   = 0
    em.seh_saved_esp       = 0
    global ongoingException
    ongoingException = False
    # NOTE: seh_prev_pc is intentionally NOT cleared here.
    # The emulation loop uses it as the restart signal and clears it itself.

# ============================================================
# handle_except_handler3
# ============================================================
def handle_except_handler3(uc, em, frame: int,
                            p_record: int, p_ptrs: int, p_context: int):
    try:
        raw_scope_ptr = bytes(uc.mem_read(frame + 0x08, 4))
        scope_ptr     = int.from_bytes(raw_scope_ptr, 'little')

        raw_try_level = bytes(uc.mem_read(frame + 0x0C, 4))
        try_level     = int.from_bytes(raw_try_level, 'little')

        # frame = EBP - 0x10, so the function's EBP value = frame + 0x10.
        # This is address arithmetic, NOT a memory dereference.
        # mem_read(frame + 0x10) would give you the caller's saved EBP, not
        # the protected function's EBP.
        saved_ebp = frame + 0x10

        print(f"[EH3] frame=0x{frame:x}  scope_ptr=0x{scope_ptr:x}  "
              f"try_level=0x{try_level:x}  saved_ebp=0x{saved_ebp:x}")

        if try_level == EH3_TOPMOST_TRY_LEVEL or scope_ptr == 0:
            print("[EH3] TryLevel == -1 or no scope table → CONTINUE_SEARCH")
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


# ============================================================
# EH3 scope walker  (no cookie logic)
# ============================================================
def _eh3_try_scope(uc, em):
    visited = set()

    while True:
        level = em.seh_eh3_try_level

        if level == EH3_TOPMOST_TRY_LEVEL:
            print("[EH3] exhausted all scope entries → CONTINUE_SEARCH")
            _eh3_emit_continue_search(uc, em)
            return

        if level in visited:
            print(f"[EH3] scope[{level}] already visited → CONTINUE_SEARCH")
            _eh3_emit_continue_search(uc, em)
            return
        visited.add(level)

        entry = readScopeEntry(uc, em.seh_eh3_scope_ptr, level)
        print(f"[EH3] scope[{level}]: enclosing={entry.EnclosingLevel}  "
              f"filter=0x{entry.FilterFunc:x}  handler=0x{entry.HandlerFunc:x}")

        if entry.FilterFunc == 0:
            print(f"[EH3] scope[{level}] is __finally – skipping")
            em.seh_eh3_try_level = entry.EnclosingLevel & 0xFFFFFFFF
            continue

        saved_ebp = em.seh_eh3_saved_ebp
        slot_addr = (saved_ebp - 0x14) & 0xFFFFFFFF
        try:
            uc.mem_write(slot_addr, em.seh_eh3_p_ptrs.to_bytes(4, 'little'))
            print(f"[EH3] wrote p_ptrs=0x{em.seh_eh3_p_ptrs:x} "
                  f"to [ebp-0x14]=0x{slot_addr:x}")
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
            import capstone
            md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
            code = bytes(uc.mem_read(entry.FilterFunc, 32))
            print(f"[EH3] filter disasm @ 0x{entry.FilterFunc:x}:")
            for insn in md.disasm(code, entry.FilterFunc):
                print(f"  0x{insn.address:x}: {insn.mnemonic} {insn.op_str}")
        except Exception as e:
            print(f"[EH3] disasm failed: {e}")

        try:
            p_ptrs_val   = int.from_bytes(bytes(uc.mem_read(slot_addr,    4)), 'little')
            p_record_val = int.from_bytes(bytes(uc.mem_read(p_ptrs_val,   4)), 'little')
            exc_code_val = int.from_bytes(bytes(uc.mem_read(p_record_val, 4)), 'little')
            print(f"[EH3] chain: [ebp-0x14]=0x{p_ptrs_val:x} → "
                  f"ExceptionRecord*=0x{p_record_val:x} → "
                  f"ExceptionCode=0x{exc_code_val:x}")
        except Exception as e:
            print(f"[EH3] chain read failed: {e}")
        return


def _eh3_filter_returned(uc, em):
    em.seh_eh3_in_filter = False
    filter_result = uc.reg_read(UC_X86_REG_EAX)
    level         = em.seh_eh3_try_level
    entry         = readScopeEntry(uc, em.seh_eh3_scope_ptr, level)

    print(f"[EH3] filter returned 0x{filter_result:x} for scope[{level}]")

    if filter_result == 1:
        print(f"[EH3] EXECUTE_HANDLER → 0x{entry.HandlerFunc:x}")
        from unicorn.x86_const import UC_X86_REG_EBP
        uc.reg_write(UC_X86_REG_EBP, em.seh_eh3_saved_ebp)
        uc.reg_write(UC_X86_REG_ESP, em.seh_eh3_frame + 0x18)
        uc.reg_write(UC_X86_REG_EIP, entry.HandlerFunc)
        _clear_eh3_state(em)
        _clear_seh_state(em)

    elif filter_result == 0:
        print(f"[EH3] CONTINUE_SEARCH → descending to scope[{entry.EnclosingLevel}]")
        em.seh_eh3_try_level = entry.EnclosingLevel & 0xFFFFFFFF
        _eh3_try_scope(uc, em)

    else:
        # EXCEPTION_CONTINUE_EXECUTION (-1 / 0xFFFFFFFF)
        print("[EH3] CONTINUE_EXECUTION → resuming at faulting instruction")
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
        restoreContext(uc, ctx, em.arch)
        em.seh_prev_pc = ctx.Eip
        _clear_eh3_state(em)
        _clear_seh_state(em)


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


# ============================================================
# EH4 scope walker  (cookie-aware, fully separate from EH3)
# ============================================================
def _eh4_try_scope(uc, em):
    visited = set()

    while True:
        level = em.seh_eh4_try_level

        if level == EH4_TOPMOST_TRY_LEVEL:
            print("[EH4] exhausted all scope entries → CONTINUE_SEARCH")
            _eh4_emit_continue_search(uc, em)
            return

        if level in visited:
            print(f"[EH4] scope[{level}] already visited → CONTINUE_SEARCH")
            _eh4_emit_continue_search(uc, em)
            return
        visited.add(level)

        entry = readScopeEntry(uc, em.seh_eh4_scope_ptr, level)
        print(f"[EH4] scope[{level}]: enclosing={entry.EnclosingLevel}  "
              f"filter=0x{entry.FilterFunc:x}  handler=0x{entry.HandlerFunc:x}")

        if entry.FilterFunc == 0:
            print(f"[EH4] scope[{level}] is __finally – skipping")
            em.seh_eh4_try_level = entry.EnclosingLevel & 0xFFFFFFFF
            continue

        saved_ebp = em.seh_eh4_saved_ebp
        slot_addr = (saved_ebp - 0x14) & 0xFFFFFFFF
        try:
            uc.mem_write(slot_addr, em.seh_eh4_p_ptrs.to_bytes(4, 'little'))
            print(f"[EH4] wrote p_ptrs=0x{em.seh_eh4_p_ptrs:x} "
                  f"to [ebp-0x14]=0x{slot_addr:x}")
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
            import capstone
            md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
            code = bytes(uc.mem_read(entry.FilterFunc, 32))
            print(f"[EH4] filter disasm @ 0x{entry.FilterFunc:x}:")
            for insn in md.disasm(code, entry.FilterFunc):
                print(f"  0x{insn.address:x}: {insn.mnemonic} {insn.op_str}")
        except Exception as e:
            print(f"[EH4] disasm failed: {e}")

        try:
            p_ptrs_val   = int.from_bytes(bytes(uc.mem_read(slot_addr,    4)), 'little')
            p_record_val = int.from_bytes(bytes(uc.mem_read(p_ptrs_val,   4)), 'little')
            exc_code_val = int.from_bytes(bytes(uc.mem_read(p_record_val, 4)), 'little')
            print(f"[EH4] chain: [ebp-0x14]=0x{p_ptrs_val:x} → "
                  f"ExceptionRecord*=0x{p_record_val:x} → "
                  f"ExceptionCode=0x{exc_code_val:x}")
        except Exception as e:
            print(f"[EH4] chain read failed: {e}")
        return

def _install_cookie_watchpoint(uc, em, cookie_slot: int, expected: int):
    """
    Install a one-shot UC_HOOK_MEM_WRITE watchpoint on cookie_slot.
    Logs the EIP and value of any write that overwrites the cookie we just set.
    Remove it once the handler body returns (or on the first hit).
    """
    from unicorn import UC_HOOK_MEM_WRITE
    from unicorn.x86_const import UC_X86_REG_EIP

    hook_handle = [None]   # mutable cell so the callback can remove itself

    def _on_write(uc, access, address, size, value, user_data):
        if address != cookie_slot:
            return
        eip = uc.reg_read(UC_X86_REG_EIP)
        ebp = uc.reg_read(UC_X86_REG_EBP)
        esp = uc.reg_read(UC_X86_REG_ESP)
        print(f"[GS-WATCH]   EBP=0x{ebp:x}  ESP=0x{esp:x}")
        print(f"[GS-WATCH] *** WRITE to cookie_slot 0x{cookie_slot:x} ***")
        print(f"[GS-WATCH]   EIP=0x{eip:x}  size={size}  value=0x{value:x}")
        print(f"[GS-WATCH]   expected=0x{expected:x}  match={value == expected}")
        # Dump the 8 DWORDs around the write for context
        try:
            window = bytes(uc.mem_read(cookie_slot - 0x10, 0x30))
            for i in range(0, len(window), 4):
                addr = cookie_slot - 0x10 + i
                val  = int.from_bytes(window[i:i+4], 'little')
                marker = " ← COOKIE" if addr == cookie_slot else ""
                print(f"[GS-WATCH]   0x{addr:x}: 0x{val:08x}{marker}")
        except Exception as e:
            print(f"[GS-WATCH]   mem dump failed: {e}")


        try:
            import capstone
            md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
            code = bytes(uc.mem_read(eip, 32))
            print(f"[EH4] cookie write disasm @ 0x{eip:x}:")
            for insn in md.disasm(code, eip):
                print(f"  0x{insn.address:x}: {insn.mnemonic} {insn.op_str}")
        except Exception as e:
            print(f"[EH4] disasm failed: {e}")
        # Remove the hook after first hit so it doesn't fire forever
        # if hook_handle[0] is not None:
        #     try:
        #         uc.hook_del(hook_handle[0])
        #         hook_handle[0] = None
        #         print("[GS-WATCH] watchpoint removed")
        #     except Exception as e:
        #         print(f"[GS-WATCH] hook_del failed: {e}")

    h = uc.hook_add(UC_HOOK_MEM_WRITE, _on_write)
    hook_handle[0] = h
    print(f"[GS-WATCH] watchpoint installed on 0x{cookie_slot:x}  "
          f"hook_handle={h}")
    
    # Also stash on em so it can be cleaned up externally if needed
    em._cookie_watchpoint_handle = h
    em._cookie_watchpoint_uc     = uc

def _eh4_filter_returned(uc, em):
    em.seh_eh4_in_filter = False
    filter_result = uc.reg_read(UC_X86_REG_EAX)
    level         = em.seh_eh4_try_level
    entry         = readScopeEntry(uc, em.seh_eh4_scope_ptr, level)

    print(f"[EH4] filter returned 0x{filter_result:x} for scope[{level}]")

    if filter_result == 1:
        saved_ebp    = em.seh_eh4_saved_ebp
        handler_addr = entry.HandlerFunc
        frame        = em.seh_eh4_frame

        # ── Fix 5: re-validate cookies before transferring to handler ─────────
        scope_header = getattr(em, 'seh_eh4_scope_header', em.seh_eh4_scope_ptr - 0x10)
        if not _eh4_validate_cookies(uc, em, scope_header, saved_ebp):
            print("[EH4] cookie re-validation failed before handler transfer → CONTINUE_SEARCH")
            _eh4_emit_continue_search(uc, em)
            return

        ebp_minus_18 = (saved_ebp - 0x18) & 0xFFFFFFFF
        stored_esp = int.from_bytes(bytes(uc.mem_read(ebp_minus_18, 4)), 'little')
        print(f"[EH4-DEBUG] [ebp-0x18]=0x{ebp_minus_18:x} → stored_esp=0x{stored_esp:x}")
        for off in range(-0x20, 0x04, 4):
            addr = (saved_ebp + off) & 0xFFFFFFFF
            val = int.from_bytes(bytes(uc.mem_read(addr, 4)), 'little')
            print(f"[EH4-DEBUG]   [ebp{off:+#x}] @ 0x{addr:x} = 0x{val:x}")

        print(f"[EH4] EXECUTE_HANDLER → 0x{handler_addr:x}")

        # ── Fix 4: update TryLevel to EnclosingLevel; keep frame installed ────
        # Real _except_handler4 writes EnclosingLevel back to
        # RegistrationNode->TryLevel and leaves the frame in the SEH chain.
        # The handler body itself (or the final __finally via RtlUnwind) will
        # tear the frame down when the protected function returns normally.
        enclosing = entry.EnclosingLevel & 0xFFFFFFFF
        uc.mem_write(frame + 0x0C, enclosing.to_bytes(4, 'little'))
        print(f"[EH4] updated frame+0x0C (TryLevel) → 0x{enclosing:x}  "
              f"(frame 0x{frame:x} stays installed in SEH chain)")

        from unicorn.x86_const import UC_X86_REG_EBP
        uc.reg_write(UC_X86_REG_EBP, saved_ebp)
        uc.reg_write(UC_X86_REG_ESP, stored_esp)
        uc.reg_write(UC_X86_REG_EIP, handler_addr)
        _clear_eh4_state(em)
        _clear_seh_state(em)

    elif filter_result == 0:
        print(f"[EH4] CONTINUE_SEARCH → descending to scope[{entry.EnclosingLevel}]")
        em.seh_eh4_try_level = entry.EnclosingLevel & 0xFFFFFFFF
        _eh4_try_scope(uc, em)

    else:
        # EXCEPTION_CONTINUE_EXECUTION (-1 / 0xFFFFFFFF)
        print("[EH4] CONTINUE_EXECUTION → resuming at faulting instruction")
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
        restoreContext(uc, ctx, em.arch)
        em.seh_prev_pc = ctx.Eip
        _clear_eh4_state(em)
        _clear_seh_state(em)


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
    em.seh_eh4_scope_header = 0   # Fix 5: clear stashed header too
    em.seh_eh4_saved_ebp    = 0
    em.seh_eh4_try_level    = 0
    em.seh_eh4_p_ptrs       = 0
    em.seh_eh4_p_record     = 0
    em.seh_eh4_p_context    = 0
    em.seh_eh4_in_filter    = False


# ============================================================
# hook_interrupt
# ============================================================
def hook_interrupt(uc, intnum, user_data):
    """UC_HOOK_INTR callback - handles INT3, INT2D, single step."""
    em = user_data
    eip = uc.reg_read(UC_X86_REG_EIP)
    print(f"[SEH] hook_interrupt: intnum=0x{intnum:x}  EIP=0x{eip:x}")

    if intnum == 3:
        # Unicorn EIP points to the byte AFTER INT3 when hook fires.
        # Subtract 1 to get the address of the INT3 itself, which is
        # what Windows puts in ExceptionAddress and what we resume past.
        dispatch_seh(uc, em,
                     except_code    = STATUS_BREAKPOINT,
                     except_address = eip - 1)

    elif intnum == 0x2d:
        # INT2D is 2 bytes (CD 2D), EIP points past both
        dispatch_seh(uc, em,
                     except_code    = STATUS_BREAKPOINT,
                     except_address = eip - 2)

    elif intnum == 1:
        # Single step - clear trap flag, resume at current EIP
        eflags = uc.reg_read(UC_X86_REG_EFLAGS)
        eflags &= ~0x100
        uc.reg_write(UC_X86_REG_EFLAGS, eflags)
        dispatch_seh(uc, em,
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