#include <stdint.h>

#ifdef _WIN32
#define BEAST_EXPORT __declspec(dllexport)
#else
#define BEAST_EXPORT __attribute__((visibility("default")))
#endif

#include "loop_step.c"

typedef void (*BlockCallback)(void *, uint64_t, uint32_t, void *);

typedef struct {
    uint64_t base;
    uint8_t widths[64];
    uint32_t length;
    uint64_t stores;
    int (*readMemory)(void *, uint64_t, void *, uint64_t);
    uint8_t expected[64];
    uint32_t byteLength;
    uint32_t branchCondition;
    int flagsReg;
    int (*readFlags)(void *, const int *, void **, int);
    void *loopStep;
} CountPlan;

typedef struct {
    CountPlan base;
    uint8_t expectedWide[256];
} WideCountPlan;

#ifdef _WIN32
#define BEAST_NOINLINE __declspec(noinline)
#else
#define BEAST_NOINLINE __attribute__((noinline))
#endif

/* Kept separate so ordinary short plans keep their original stack footprint. */
static BEAST_NOINLINE int checkWideRemainder(void *engine, uint64_t pc, const CountPlan *plan) {
    const WideCountPlan *wide = (const WideCountPlan *)plan;
    uint8_t actual[256];
    uint32_t offset, length, j;
    if (pc < plan->base || pc - plan->base >= plan->byteLength ||
            plan->byteLength > sizeof(actual))
        return 0;
    offset = (uint32_t)(pc - plan->base);
    length = plan->byteLength - offset;
    if (plan->readMemory(engine, pc, actual, length))
        return 0;
    for (j = 0; j < length; ++j)
        if (actual[j] != wide->expectedWide[offset + j])
            return 0;
    return 1;
}

typedef struct {
    uint32_t count;
    uint32_t entered;
    const uint64_t *bounds;
    uint64_t prefixStart;
    uint64_t prefixEnd;
    uint64_t prefixSkipped;
    const CountPlan *countPlan;
    uint64_t nextPC;
    uint32_t consumed;
    uint32_t allowance;
    uint64_t mixedBase;
    uint64_t mixedMask;
    uint64_t mixedSkipped;
    uint64_t branchSkipped;
    uint64_t branchFallbacks;
    uint32_t repeatBudget, repeatConsumed, repeatBlocks;
    int repeatRegs[2];
} ChainState;

typedef struct {
    ChainState *state;
    BlockCallback callback;
} ChainHook;

BEAST_EXPORT uint32_t beastChainVersion(void) {
    return 7;
}

BEAST_EXPORT uint32_t beastChainStateSize(void) {
    return (uint32_t)sizeof(ChainState);
}

typedef int (*ReadRegisterBatch)(void *, const int *, void **, int);
typedef int (*ReadMemory)(void *, uint64_t, void *, uint64_t);

typedef struct {
    ReadRegisterBatch readRegisters;
    ReadMemory readMemory;
    uint64_t address;
    uint64_t code;
    uint64_t target;
    uint64_t value[3];
    int reg[3];
    uint32_t width;
    uint32_t size;
    uint32_t kind;
} TransferRead;

typedef struct {
    CountPlan base;
    TransferRead tail;
    uint8_t tailBytes[64];
    uint32_t split;
} CountPair;

enum { BEAST_COUNT_PAIR = 1u << 8, BEAST_BRANCH_MASK = 255u };

BEAST_EXPORT int beastSupportsPairRepeat(void) { return 1; }

BEAST_EXPORT uint32_t beastCountPairSize(void) {
    return (uint32_t)sizeof(CountPair);
}

BEAST_EXPORT int beastCheckMixed(void *, TransferRead *, const uint8_t *);

BEAST_EXPORT void beastChainBlock(void *engine, uint64_t pc, uint32_t size, void *data) {
    ChainHook *hook = data;
    ChainState *state = hook->state;
    uint32_t i = state->entered;
    state->mixedMask = 0;
    const CountPlan *plan = state->countPlan;
    if (plan && (plan->branchCondition & BEAST_COUNT_PAIR)) {
        CountPair *pair = (CountPair *)plan;
        if (!state->repeatBlocks && state->consumed == pair->split && state->allowance > pair->split &&
                pc == pair->tail.address && size == pair->tail.size &&
                beastCheckMixed(engine, &pair->tail, pair->tailBytes)) {
            state->nextPC = pc;
            state->repeatBlocks = 1;
            return;
        }
    }
    if (plan && state->repeatBudget && state->consumed == plan->length &&
            pc == plan->base && size == plan->byteLength &&
            state->repeatConsumed + state->consumed < state->repeatBudget) {
        LoopStep *step = plan->loopStep;
        uint64_t flags[2] = {0, 0};
        void *values[2] = {&flags[0], &flags[1]};
        uint8_t bytes[256];
        uint32_t j;
        const uint8_t *expected = plan->byteLength > 64 ? ((const WideCountPlan *)plan)->expectedWide : plan->expected;
        if (!step || !step->armed || step->pending != 1 || !plan->byteLength || plan->byteLength > 256 ||
                plan->readMemory(engine, pc, bytes, plan->byteLength) ||
                plan->readFlags(engine, state->repeatRegs, values, 2) ||
                (flags[0] & 0x100) || (flags[1] & 0xff)) goto repeatHandoff;
        for (j = 0; j < plan->byteLength; ++j)
            if (bytes[j] != expected[j]) goto repeatHandoff;
        if ((plan->branchCondition & BEAST_COUNT_PAIR) && (step->total == UINT64_MAX || ((step->total + 1) & 63) == 0 || (step->hard && step->total + 1 >= step->hard))) goto repeatHandoff;
        state->repeatConsumed += state->consumed;
        state->consumed = 0;
        state->nextPC = pc;
        state->allowance = state->repeatBudget - state->repeatConsumed;
        if (state->allowance > plan->length) state->allowance = plan->length;
        if (plan->branchCondition & BEAST_COUNT_PAIR) state->repeatBlocks = 0;
        else state->repeatBlocks++;
        return;
    }
repeatHandoff:
    if (i < state->count && state->bounds[2 * i] == pc && state->bounds[2 * i + 1] - pc == size) {
        state->entered = i + 1;
        return;
    }
    hook->callback(engine, pc, size, 0);
}

static int branchTaken(uint32_t condition, uint64_t flags) {
    int cf = (int)(flags & 1), pf = (int)((flags >> 2) & 1);
    int zf = (int)((flags >> 6) & 1), sf = (int)((flags >> 7) & 1);
    int of = (int)((flags >> 11) & 1), value;
    switch (condition >> 1) {
        case 0: value = of; break;
        case 1: value = cf; break;
        case 2: value = zf; break;
        case 3: value = cf || zf; break;
        case 4: value = sf; break;
        case 5: value = pf; break;
        case 6: value = sf != of; break;
        default: value = zf || (sf != of); break;
    }
    return value ^ (condition & 1);
}

BEAST_EXPORT void beastChainCode(void *engine, uint64_t pc, uint32_t size, void *data) {
    ChainHook *hook = data;
    ChainState *state = hook->state;
    if (state->countPlan) {
        const CountPlan *plan = state->countPlan;
        uint32_t i = state->consumed;
        if (i < state->allowance && i < plan->length && pc == state->nextPC && size == plan->widths[i] &&
                (!(plan->branchCondition & BEAST_COUNT_PAIR) || state->repeatBlocks || i < ((const CountPair *)plan)->split)) {
            if (i && (plan->stores & ((uint64_t)1 << (i - 1)))) {
                if (plan->byteLength > 64) {
                    if (!checkWideRemainder(engine, pc, plan))
                        goto handoff;
                } else {
                uint8_t bytes[64];
                uint32_t offset = (uint32_t)(pc - plan->base);
                uint32_t length = plan->byteLength - offset, j;
                if (offset >= plan->byteLength || length > sizeof(bytes) ||
                        plan->readMemory(engine, pc, bytes, length))
                    goto handoff;
                for (j = 0; j < length; ++j)
                    if (bytes[j] != plan->expected[offset + j])
                        goto handoff;
                }
            }
            if (i + 1 == plan->length && plan->branchCondition) {
                uint64_t flags = 0;
                void *value = &flags;
                int taken;
                if (!plan->readFlags || plan->readFlags(engine, &plan->flagsReg, &value, 1)) goto handoff;
                taken = branchTaken((plan->branchCondition & BEAST_BRANCH_MASK) - 1, flags);
                if (plan->loopStep && ((LoopStep *)plan->loopStep)->armed) {
                    if (state->repeatBudget) {
                        if (!beastStepRepeatedLoop(engine, plan->loopStep, taken)) goto handoff;
                    } else if (!beastStepLoop(engine, plan->loopStep, taken)) goto handoff;
                } else if (taken) {
                    state->branchFallbacks++;
                    goto handoff;
                }
                state->branchSkipped++;
            }
            state->nextPC += size;
            state->consumed = i + 1;
            return;
        }
handoff:
        hook->callback(engine, pc, size, 0);
        return;
    }
    if (state->prefixStart <= pc && pc < state->prefixEnd && size <= state->prefixEnd - pc) {
        state->prefixSkipped++;
        return;
    }
    /* Memory sites always reach BEAST. Only count ordinary callbacks in a span
       already admitted by its live byte, scheduler and observation checks. */
    if (state->mixedMask && pc - state->mixedBase < 64 &&
            (state->mixedMask & ((uint64_t)1 << (pc - state->mixedBase)))) {
        state->mixedSkipped++;
        return;
    }
    if (state->count && state->entered) {
        uint32_t i = 2 * (state->entered - 1);
        if (state->bounds[i] <= pc && pc < state->bounds[i + 1] && size <= state->bounds[i + 1] - pc) {
            return;
        }
    }
    hook->callback(engine, pc, size, 0);
}

BEAST_EXPORT uint32_t beastTransferSize(void) {
    return (uint32_t)sizeof(TransferRead);
}

BEAST_EXPORT int beastReadTransfer(void *engine, TransferRead *site) {
    uint64_t code = 0;
    void *values[3] = {&site->value[0], &site->value[1], &site->value[2]};
    if (site->size > 5 || (site->width != 4 && site->width != 8))
        return 0;
    if (site->readMemory(engine, site->address, &code, site->size) || code != site->code)
        return 0;
    if (site->readRegisters(engine, site->reg, values, site->kind == 0 ? 2 : 3))
        return 0;
    if ((site->value[0] & 0x100) || (site->value[1] & 0xff))
        return 0;
    if (site->kind == 2) {
        uint64_t target = 0;
        if (site->readMemory(engine, site->value[2], &target, site->width))
            return 0;
        site->target = target;
    } else if (site->kind == 1) {
        site->target = site->value[2];
    }
    return 1;
}

/* Check guest code and debug state only. Unicorn executes the memory operand. */
BEAST_EXPORT int beastCheckMixed(void *engine, TransferRead *site, const uint8_t *expected) {
    uint8_t actual[64];
    void *values[2] = {&site->value[0], &site->value[1]};
    uint32_t i;
    if (!site->size || site->size > sizeof(actual))
        return 0;
    if (site->readMemory(engine, site->address, actual, site->size))
        return 0;
    for (i = 0; i < site->size; ++i) {
        if (actual[i] != expected[i])
            return 0;
    }
    if (site->readRegisters(engine, site->reg, values, 2))
        return 0;
    return !(site->value[0] & 0x100) && !(site->value[1] & 0xff);
}

BEAST_EXPORT int beastBeginCount(void *engine, ChainState *state, const CountPlan *plan,
        TransferRead *site, const uint8_t *bytes, uint32_t allowance) {
    if (!allowance || plan->length == 0 || plan->length > 64 ||
            !beastCheckMixed(engine, site, bytes))
        return 0;
    state->repeatBudget = state->repeatConsumed = state->repeatBlocks = 0;
    state->nextPC = plan->base;
    state->consumed = 0;
    state->allowance = allowance;
    state->countPlan = plan;
    return 1;
}

typedef struct {
    TransferRead reader;
    ChainState *state;
    uint64_t mask;
    uint8_t expected[64];
} CountedAccess;

BEAST_EXPORT int beastBeginMixedCount(void *engine, CountedAccess *site) {
    ChainState *state = site->state;
    state->mixedMask = 0;
    if (!beastCheckMixed(engine, &site->reader, site->expected))
        return 0;
    state->mixedBase = site->reader.address;
    state->mixedMask = site->mask;
    return 1;
}

typedef void (*MemoryCallback)(void *, int, uint64_t, int, int64_t, void *);
typedef struct {
    const uint64_t *guard;
    MemoryCallback callback;
    uint64_t ordinaryReads;
} ReadHook;

/* Only replaces BEAST's dedicated guard-read hook. Unicorn still dispatches
   other read hooks, performs the access, and delivers MMIO and faults. */
BEAST_EXPORT void beastGuardRead(void *engine, int kind, uint64_t address,
        int size, int64_t value, void *data) {
    ReadHook *hook = data;
    uint64_t guard = hook->guard[0];
    if (hook->guard[1] && address >= guard && address - guard < 4096) {
        hook->callback(engine, kind, address, size, value, 0);
    } else {
        ++hook->ordinaryReads;
    }
}

BEAST_EXPORT uint32_t beastCountPlanSize(void) {
    return (uint32_t)sizeof(CountPlan);
}

BEAST_EXPORT uint32_t beastReadHookSize(void) {
    return (uint32_t)sizeof(ReadHook);
}

/* Only this optional entry point uses CPython. Its public API functions and
   strong object references are supplied by the running interpreter. No host
   Python import library or interpreter-private structure is required. */
typedef struct {
    int (*acquire)(void);
    void (*release)(int);
    void *(*dictGet)(void *, void *);
    void *(*attr)(void *, void *);
    void (*decref)(void *);
    void *(*integer)(unsigned long long);
    int (*contains)(void *, void *);
    void (*clearError)(void);
    void *(*typeOf)(void *);
    int (*equal)(void *, void *, int);
} WritePython;

typedef struct {
    WritePython py;
    void *globals, *cpu, *em, *maps, *pages, *gran;
    void *noneValue, *trueValue, *falseValue, *intType;
    void *emName, *mapsName, *mixedName, *provenanceName;
    void *trackingName, *pagesName, *granName;
    void *accountName, *account, *methodType, *guardName, *guardFunction;
    const uint64_t *guard;
    MemoryCallback callback;
    uint64_t skipped, forwarded;
    const ChainState *state;
    void *controller;
    uint64_t deferred;
    uint32_t allowDeferred;
} WriteHook;

BEAST_EXPORT uint32_t beastWriteHookSize(void) {
    return (uint32_t)sizeof(WriteHook);
}

/* Test identity while holding the GIL. Unexpected or missing attributes
   defer to the original callback, which retains its normal error handling. */
static int attributeMatches(WriteHook *h, void *object, void *name,
        void *expected, void *comparableType) {
    void *value = h->py.attr(object, name);
    if (!value) {
        h->py.clearError();
        return 0;
    }
    int same = value == expected;
    /* A bound method or an equal integer may have a fresh identity. Only
       compare exact built-in types, never arbitrary map/flag objects. */
    if (!same && comparableType) {
        void *type = h->py.typeOf(value);
        if (type) {
            same = type == comparableType && h->py.equal(value, expected, 2) == 1;
            h->py.decref(type);
        }
        if (!same)
            h->py.clearError();
    }
    h->py.decref(value);
    return same;
}

static int ordinaryWrite(WriteHook *h, uint64_t address, int mixed) {
    if (h->py.dictGet(h->globals, h->emName) != h->em ||
        h->py.dictGet(h->globals, h->mapsName) != h->maps ||
        h->py.dictGet(h->globals, h->guardName) != h->guardFunction ||
        !attributeMatches(h, h->cpu, h->mixedName, mixed ? h->controller : h->noneValue, 0) ||
        !attributeMatches(h, h->em, h->provenanceName, h->falseValue, 0) ||
        !attributeMatches(h, h->maps, h->accountName, h->account, h->methodType))
        return 0;

    void *tracking = h->py.attr(h->maps, h->trackingName);
    if (!tracking) {
        h->py.clearError();
        return 0;
    }
    int disabled = tracking == h->falseValue;
    int enabled = tracking == h->trueValue;
    h->py.decref(tracking);
    if (disabled && !mixed)
        return 1;
    if ((!enabled && !disabled) || !attributeMatches(h, h->maps, h->granName, h->gran, h->intType) ||
        !attributeMatches(h, h->maps, h->pagesName, h->pages, 0))
        return 0;

    /* Read the current dict. In-place edits to API mappings take effect on
       the very next store, even inside the same guest basic block. */
    void *key = h->py.integer(address & ~(uint64_t)0xffff);
    if (!key) {
        h->py.clearError();
        return 0;
    }
    int found = h->py.contains(h->pages, key);
    h->py.decref(key);
    if (found < 0)
        h->py.clearError();
    return found == 0;
}

BEAST_EXPORT void beastOrdinaryWrite(void *engine, int kind, uint64_t address,
        int size, int64_t value, void *data) {
    WriteHook *h = data;
    /* Only a single-page store can be excluded by one chunk lookup.
       Boundary and IDT stores always follow the normal Python path. */
    const CountPlan *plan = h->state ? h->state->countPlan : 0;
    int mixed = plan != 0;
    /* Mixed plans publish their count before the next observer or slice
       exit. Never defer a store into either end of the active code span. */
    uint32_t consumed = mixed ? h->state->consumed : 0;
    int canDefer = mixed && h->allowDeferred && consumed && consumed <= 64 &&
        consumed <= plan->length && (plan->stores & ((uint64_t)1 << (consumed - 1))) &&
        plan->byteLength &&
        (address >> 12) != (plan->base >> 12) &&
        (address >> 12) != ((plan->base + plan->byteLength - 1) >> 12);
    if ((!mixed || canDefer) && size > 0 && (uint64_t)size <= 4096 - (address & 4095) &&
        (address >> 12) != 1) {
        int token = h->py.acquire();
        int skip = (!h->guard[1] || address < h->guard[0] ||
                    address - h->guard[0] >= 4096) && ordinaryWrite(h, address, mixed);
        h->py.release(token);
        if (skip) {
            ++h->skipped;
            if (mixed)
                ++h->deferred;
            return;
        }
    }
    ++h->forwarded;
    h->callback(engine, kind, address, size, value, 0);
}

/* Optional ordinary-fallback routing. The original version-4 ABI is unchanged.
   Both callbacks still enter Python. The ordinary hook performs every existing
   instruction check; this extension only removes redundant route selection. */
typedef struct { uint64_t start, end; } FallbackRoute;
typedef struct {
    ChainHook base;
    FallbackRoute *route;
    BlockCallback ordinary;
} RoutedChainHook;

BEAST_EXPORT uint32_t beastFallbackRouteSize(void) {
    return (uint32_t)sizeof(FallbackRoute);
}
BEAST_EXPORT uint32_t beastRoutedChainHookSize(void) {
    return (uint32_t)sizeof(RoutedChainHook);
}
BEAST_EXPORT void beastChainBlockRouted(void *engine, uint64_t pc, uint32_t size, void *data) {
    RoutedChainHook *hook = data;
    hook->route->end = 0;
    beastChainBlock(engine, pc, size, &hook->base);
}
BEAST_EXPORT void beastChainCodeRouted(void *engine, uint64_t pc, uint32_t size, void *data) {
    RoutedChainHook *hook = data;
    ChainState *state = hook->base.state;
    FallbackRoute *route = hook->route;
    if (pc < route->end && route->start <= pc && size <= route->end - pc &&
            !state->countPlan && !state->count && !state->mixedMask &&
            !(state->prefixStart <= pc && pc < state->prefixEnd)) {
        hook->ordinary(engine, pc, size, 0);
        return;
    }
    beastChainCode(engine, pc, size, &hook->base);
}

/* Optional wider mixed plan: same counters, observer handoffs and store checks. */
BEAST_EXPORT uint32_t beastWideCountPlanSize(void) {
    return (uint32_t)sizeof(WideCountPlan);
}
BEAST_EXPORT int beastBeginWideCount(void *engine, ChainState *state, const CountPlan *plan,
        TransferRead *site, const uint8_t *expected, uint32_t allowance) {
    const WideCountPlan *wide = (const WideCountPlan *)plan;
    uint8_t actual[256];
    void *values[2] = {&site->value[0], &site->value[1]};
    uint32_t i, length = 0;
    if (!allowance || !plan->length || plan->length > 64 ||
            plan->byteLength <= 64 || plan->byteLength > sizeof(actual) ||
            site->size != plan->byteLength || site->address != plan->base)
        return 0;
    for (i = 0; i < plan->length; ++i) {
        if (!plan->widths[i] || plan->widths[i] > 15)
            return 0;
        length += plan->widths[i];
    }
    if (length != plan->byteLength || site->readMemory(engine, site->address, actual, length))
        return 0;
    for (i = 0; i < length; ++i)
        if (actual[i] != expected[i] || actual[i] != wide->expectedWide[i])
            return 0;
    if (site->readRegisters(engine, site->reg, values, 2) ||
            (site->value[0] & 0x100) || (site->value[1] & 0xff))
        return 0;
    state->repeatBudget = state->repeatConsumed = state->repeatBlocks = 0;
    state->nextPC = plan->base;
    state->consumed = 0;
    state->allowance = allowance;
    state->countPlan = plan;
    return 1;
}

#include <stddef.h>
typedef struct {
    void *engine;
    int (*writeMemory)(void *, uint64_t, const void *, size_t);
    int (*control)(void *, int, ...);
    uint64_t begin;
    uint64_t end;
    int removeCache;
} PrimaryWrite;

BEAST_EXPORT int beastWritePrimary(PrimaryWrite *context, uint64_t address, const void *data, size_t size) {
    int status = context->writeMemory(context->engine, address, data, size);
    if (status || !size || address >= context->end)
        return status;
    uint64_t end = size > context->end - address ? context->end : address + size;
    uint64_t begin = address > context->begin ? address : context->begin;
    if (begin < end) {
        status = context->control(context->engine, context->removeCache, begin, end);
        if (status)
            return -status;
    }
    return 0;
}

BEAST_EXPORT uint32_t beastPrimaryWriteSize(void) {
    return (uint32_t)sizeof(PrimaryWrite);
}
