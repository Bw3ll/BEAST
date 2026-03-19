# ============================================================
# SEH constants
# ============================================================
SEH_RETURN_ADDR              = 0x00DEAD00   # sentinel - must be mapped with RET
EXCEPTION_CONTINUE_EXECUTION = 0            # handler handled it, resume
EXCEPTION_CONTINUE_SEARCH    = 1            # handler didn't handle it, try next
SEH_CHAIN_END_32             = 0xFFFFFFFF
SEH_CHAIN_END_64             = 0xFFFFFFFFFFFFFFFF

# Exception codes
STATUS_BREAKPOINT             = 0x80000003
STATUS_SINGLE_STEP            = 0x80000004
STATUS_ACCESS_VIOLATION       = 0xC0000005
STATUS_GUARD_PAGE_VIOLATION   = 0x80000001
STATUS_ILLEGAL_INSTRUCTION    = 0xC000001D
STATUS_INTEGER_DIVIDE_BY_ZERO = 0xC0000094
STATUS_STACK_OVERFLOW         = 0xC00000FD


# ============================================================
# SEH memory allocation helper
# uses availMem from emuSimVals like heap allocations
# ============================================================
def _seh_alloc(uc, size: int) -> int:
    """Allocate a page-aligned block in emulated memory for SEH structures."""
    from beast.beast.DLLs.emu_helpers.sim_values import emuSimVals
    PAGE_SIZE   = 0x1000
    mapped_size = (size + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1)
    address     = emuSimVals.availMem
    uc.mem_map(address, mapped_size)
    emuSimVals.availMem += mapped_size
    return address


# ============================================================
# dispatch_seh
# Called when an exception occurs - sets up structures and
# redirects EIP to the first SEH handler
# ============================================================
def dispatch_seh(uc, em, except_code: int, except_address: int = 0,
                 exception_information: list = None) -> bool:
    """
    Dispatch an exception through the SEH chain.
    Returns True if a handler was found and EIP redirected.
    Returns False if no handler found (caller should check unhandled filter).
    """
    if em.arch != 32:
        print(f"[SEH] 64-bit SEH dispatch not yet implemented "
              f"(code=0x{except_code:x} addr=0x{except_address:x})")
        return False

    try:
        print(f"[SEH] dispatch_seh: code=0x{except_code:x} "
              f"addr=0x{except_address:x}")

        # ── 1. Save exception state ───────────────────────────────────────────
        em.seh_prev_pc         = except_address if except_address else \
                                 uc.reg_read(UC_X86_REG_EIP)
        em.seh_exception_code  = except_code

        # ── 2. Read SEH chain head from fs:[0] ────────────────────────────────
        head = getSEHChainHead(uc, em.arch)
        print(f"[SEH] chain head: 0x{head:x}")

        if head == SEH_CHAIN_END_32 or head == 0:
            print("[SEH] chain empty - falling back to UnhandledExceptionFilter")
            return _dispatch_unhandled(uc, em, except_code,
                                       em.seh_prev_pc, exception_information)

        # ── 3. Read first EXCEPTION_REGISTRATION node ─────────────────────────
        reg = readExceptionRegistration(uc, head, em.arch)
        print(f"[SEH] first handler: 0x{reg.Handler:x} next: 0x{reg.Next:x}")

        # ── 4. Allocate memory for structures ─────────────────────────────────
        p_record  = _seh_alloc(uc, C.sizeof(EXCEPTION_RECORD.EXCEPTION_RECORD32))
        p_context = _seh_alloc(uc, C.sizeof(CONTEXT.CONTEXT32))
        p_ptrs    = _seh_alloc(uc, C.sizeof(EXCEPTION_POINTERS.EXCEPTION_POINTERS32))

        # store on em so continue_seh can access them
        em.seh_record_address  = p_record
        em.seh_context_address = p_context
        em.seh_ptrs_address    = p_ptrs
        em.seh_current_frame   = head

        # ── 5. Write EXCEPTION_RECORD ─────────────────────────────────────────
        writeExceptionRecord(uc, p_record, em.arch,
                             exception_code         = except_code,
                             exception_flags        = 0,
                             exception_address      = em.seh_prev_pc,
                             exception_record_ptr   = 0,
                             number_parameters      = len(exception_information)
                                                      if exception_information else 0,
                             exception_information  = exception_information)

        # ── 6. Snapshot and write CONTEXT ─────────────────────────────────────
        ctx     = snapshotContext(uc, em.arch)
        ctx.Eip = em.seh_prev_pc
        uc.mem_write(p_context, bytes(ctx))

        # ── 7. Write EXCEPTION_POINTERS (for UnhandledExceptionFilter path) ───
        writeExceptionPointers(uc, p_ptrs, em.arch, p_record, p_context)

        # ── 8. Set up stack and redirect EIP to handler ───────────────────────
        _call_seh_handler(uc, em, reg.Handler, p_record, head, p_context)
        return True

    except Exception as e:
        print(f"[SEH] dispatch_seh EXCEPTION: {e}")
        print(traceback.format_exc())
        return False


def _call_seh_handler(uc, em, handler: int, p_record: int,
                      frame: int, p_context: int):
    """
    Set up the stack and redirect EIP to an SEH handler.
    Handler signature:
        EXCEPTION_DISPOSITION handler(
            EXCEPTION_RECORD* record,
            void*             frame,
            CONTEXT*          context,
            void*             dispatcher
        )
    """
    esp = uc.reg_read(UC_X86_REG_ESP)

    # push args right to left then sentinel return address
    def push(val):
        nonlocal esp
        esp -= 4
        uc.mem_write(esp, val.to_bytes(4, 'little'))

    push(0)             # dispatcher (always 0)
    push(p_context)     # context
    push(frame)         # frame - address of EXCEPTION_REGISTRATION node
    push(p_record)      # record
    push(SEH_RETURN_ADDR)  # sentinel return address

    uc.reg_write(UC_X86_REG_ESP, esp)
    uc.reg_write(UC_X86_REG_EIP, handler)

    # EBX clobber - observed Windows behavior during SEH dispatch
    uc.reg_write(UC_X86_REG_EBX, 0xFFFFFFFF)

    print(f"[SEH] redirecting EIP to handler 0x{handler:x} "
          f"esp=0x{esp:x}")


def _dispatch_unhandled(uc, em, except_code: int,
                         except_address: int,
                         exception_information: list = None) -> bool:
    """
    Fall through to UnhandledExceptionFilter if registered.
    """
    if em.unhandled_exception_filter == 0:
        print("[SEH] no UnhandledExceptionFilter registered - stopping")
        return False

    print(f"[SEH] calling UnhandledExceptionFilter at "
          f"0x{em.unhandled_exception_filter:x}")

    # allocate if not already done
    if em.seh_record_address == 0:
        p_record  = _seh_alloc(uc, C.sizeof(EXCEPTION_RECORD.EXCEPTION_RECORD32))
        p_context = _seh_alloc(uc, C.sizeof(CONTEXT.CONTEXT32))
        p_ptrs    = _seh_alloc(uc, C.sizeof(EXCEPTION_POINTERS.EXCEPTION_POINTERS32))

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

        ctx     = snapshotContext(uc, em.arch)
        ctx.Eip = except_address
        uc.mem_write(p_context, bytes(ctx))
        writeExceptionPointers(uc, p_ptrs, em.arch, p_record, p_context)

    # UnhandledExceptionFilter takes EXCEPTION_POINTERS*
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
    Called when an SEH handler returns (EIP == SEH_RETURN_ADDR).
    Reads EAX return value and either resumes execution or
    walks to the next handler in the chain.
    """
    if em.arch != 32:
        print("[SEH] 64-bit continue_seh not yet implemented")
        return

    try:
        ret_val = uc.reg_read(UC_X86_REG_EAX)
        print(f"[SEH] continue_seh: ret_val={ret_val} "
              f"current_frame=0x{em.seh_current_frame:x}")

        if ret_val == EXCEPTION_CONTINUE_EXECUTION:
            # ── Handler handled it - restore context and resume ───────────────
            print("[SEH] ExceptionContinueExecution - restoring context")
            ctx = readContext(uc, em.seh_context_address, em.arch)
            restoreContext(uc, ctx, em.arch)

            # advance past the faulting instruction
            # INT3 is 1 byte, INT2D is 2 bytes, others vary
            # use saved prev_pc + instruction size
            resume_eip = _get_resume_eip(em)
            uc.reg_write(UC_X86_REG_EIP, resume_eip)
            print(f"[SEH] resuming at 0x{resume_eip:x}")

            # clear SEH state
            _clear_seh_state(em)

        elif ret_val == EXCEPTION_CONTINUE_SEARCH:
            # ── Handler didn't handle it - walk to next ───────────────────────
            print("[SEH] ExceptionContinueSearch - walking chain")

            reg  = readExceptionRegistration(uc, em.seh_current_frame, em.arch)
            next_frame = reg.Next

            if next_frame == SEH_CHAIN_END_32 or next_frame == 0:
                # chain exhausted
                print("[SEH] chain exhausted")
                _dispatch_unhandled(uc, em, em.seh_exception_code,
                                    em.seh_prev_pc)
            else:
                # move to next handler
                em.seh_current_frame = next_frame
                next_reg = readExceptionRegistration(uc, next_frame, em.arch)
                print(f"[SEH] next handler: 0x{next_reg.Handler:x} "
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


def _get_resume_eip(em) -> int:
    """
    Calculate the EIP to resume at after ExceptionContinueExecution.
    Advances past the faulting instruction based on exception code.
    """
    if em.seh_exception_code == STATUS_BREAKPOINT:
        return em.seh_prev_pc + 1   # INT3 is 1 byte (0xCC)
    elif em.seh_exception_code == STATUS_SINGLE_STEP:
        return em.seh_prev_pc       # trap flag - resume at same instruction
    else:
        return em.seh_prev_pc + 1   # default - advance 1 byte


def _clear_seh_state(em):
    """Reset SEH state on em after exception is fully handled."""
    em.seh_prev_pc         = 0
    em.seh_exception_code  = 0
    em.seh_context_address = 0
    em.seh_record_address  = 0
    em.seh_ptrs_address    = 0
    em.seh_current_frame   = 0


# ============================================================
# hook_interrupt
# UC_HOOK_INTR callback - catches INT3, INT2D, trap flag
# ============================================================
def hook_interrupt(uc, intnum, user_data):
    """
    Called by Unicorn on software interrupts.
    Handles INT3 (3), INT2D (0x2D), and single step (1).
    """
    em = user_data
    print(f"[SEH] hook_interrupt: intnum=0x{intnum:x} "
          f"EIP=0x{uc.reg_read(UC_X86_REG_EIP):x}")

    if intnum == 3:
        # INT3 - deliberate breakpoint
        prev_pc = uc.reg_read(UC_X86_REG_EIP) - 1  # EIP points past INT3
        dispatch_seh(uc, em,
                     except_code    = STATUS_BREAKPOINT,
                     except_address = prev_pc)

    elif intnum == 0x2d:
        # INT2D - used by some anti-debug techniques
        # on real Windows EIP advances by 1 after INT2D
        prev_pc = uc.reg_read(UC_X86_REG_EIP) - 2  # INT2D is 2 bytes (CD 2D)
        dispatch_seh(uc, em,
                     except_code    = STATUS_BREAKPOINT,
                     except_address = prev_pc)

    elif intnum == 1:
        # Single step exception - trap flag was set
        prev_pc = uc.reg_read(UC_X86_REG_EIP)
        # clear trap flag so it doesn't keep firing
        eflags = uc.reg_read(UC_X86_REG_EFLAGS)
        eflags &= ~0x100  # clear TF bit
        uc.reg_write(UC_X86_REG_EFLAGS, eflags)
        dispatch_seh(uc, em,
                     except_code    = STATUS_SINGLE_STEP,
                     except_address = prev_pc)

    elif intnum == 0x29:
        # __fastfail - Windows 8+ fast failure mechanism
        # ECX contains failure code - just log and continue
        ecx = uc.reg_read(UC_X86_REG_ECX)
        print(f"[SEH] __fastfail: code=0x{ecx:x} - ignoring")

    else:
        print(f"[SEH] unhandled interrupt: 0x{intnum:x}")