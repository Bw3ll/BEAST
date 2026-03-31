import ctypes as C
import traceback
from unicorn.x86_const import UC_X86_REG_EIP, UC_X86_REG_ESP, UC_X86_REG_EBX, \
                               UC_X86_REG_EAX, UC_X86_REG_EFLAGS
from beast.beast.DLLs.emu_helpers.structures import (
    EXCEPTION_RECORD, EXCEPTION_REGISTRATION, EXCEPTION_POINTERS, CONTEXT,
    writeExceptionRecord, readExceptionRecord,
    writeExceptionRegistration, readExceptionRegistration,
    writeExceptionPointers, readExceptionPointers,
    writeContext, readContext,
    snapshotContext, restoreContext,
    getSEHChainHead, setSEHChainHead, dumpSEHChain
)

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
    """Map sentinel RET byte. Safe to call multiple times."""
    try:
        mu.mem_read(SEH_RETURN_ADDR, 1)
        print(f"[SEH] sentinel already mapped at 0x{SEH_RETURN_ADDR:x}")
    except:
        try:
            mu.mem_write(SEH_RETURN_ADDR, b'\xC3')
            print(f"[SEH] sentinel written at 0x{SEH_RETURN_ADDR:x}")
        except Exception as e:
            print(f"[SEH] failed to initialize sentinel: {e}")


# ============ #
# dispatch_seh #
# ============ #
def dispatch_seh(uc, em, except_code: int, except_address: int = 0,
                 exception_information: list = None) -> bool:
    """
    Called when an exception occurs.
    Snapshots state, allocates structures, redirects EIP to first handler.
    Returns True if a handler was found and EIP redirected.
    """
    if em.arch != 32:
        print(f"[SEH] 64-bit not yet implemented (code=0x{except_code:x})")
        return False

    try:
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

        # ── 5. Write structures ───────────────────────────────────────────────
        writeExceptionRecord(uc, p_record, em.arch,
                             exception_code        = except_code,
                             exception_flags       = 0,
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
        print(f"[SEH] first handler: 0x{reg.Handler:x}  next: 0x{reg.Next:x}")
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
    esp = uc.reg_read(UC_X86_REG_ESP)

    def push(val):
        nonlocal esp
        esp -= 4
        uc.mem_write(esp, val.to_bytes(4, 'little'))

    push(em.seh_ptrs_address)
    push(SEH_RETURN_ADDR)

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
        ret_val = uc.reg_read(UC_X86_REG_EAX)
        print(f"[SEH] continue_seh: ret_val=0x{ret_val:x}  "
              f"frame=0x{em.seh_current_frame:x}  "
              f"prev_pc=0x{em.seh_prev_pc:x}  "
              f"saved_esp=0x{em.seh_saved_esp:x}")

        if ret_val == EXCEPTION_CONTINUE_EXECUTION or ret_val == 0xFFFFFFFF:
            # ── Restore pre-exception state and resume ────────────────────────
            print("[SEH] ExceptionContinueExecution")
            ctx = readContext(uc, em.seh_context_address, em.arch)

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
                ctx.Eip = em.seh_prev_pc +1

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
                _call_seh_handler(uc, em, next_reg.Handler,
                                  em.seh_record_address,
                                  next_frame,
                                  em.seh_context_address)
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
    # NOTE: seh_prev_pc is intentionally NOT cleared here.
    # The emulation loop uses it as the restart signal and clears it itself.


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

    else:
        print(f"[SEH] unhandled interrupt: 0x{intnum:x}")