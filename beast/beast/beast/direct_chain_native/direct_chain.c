#include <stdint.h>

#ifdef _WIN32
#define BEAST_EXPORT __declspec(dllexport)
#else
#define BEAST_EXPORT __attribute__((visibility("default")))
#endif

typedef void (*BlockCallback)(void *, uint64_t, uint32_t, void *);

typedef struct {
    uint64_t base;
    uint8_t widths[64];
    uint32_t length;
    uint64_t stores;
    int (*readMemory)(void *, uint64_t, void *, uint64_t);
    uint8_t expected[64];
    uint32_t byteLength;
} CountPlan;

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
} ChainState;

typedef struct {
    ChainState *state;
    BlockCallback callback;
} ChainHook;

BEAST_EXPORT uint32_t beastChainVersion(void) {
    return 4;
}

BEAST_EXPORT uint32_t beastChainStateSize(void) {
    return (uint32_t)sizeof(ChainState);
}

BEAST_EXPORT void beastChainBlock(void *engine, uint64_t pc, uint32_t size, void *data) {
    ChainHook *hook = data;
    ChainState *state = hook->state;
    uint32_t i = state->entered;
    state->mixedMask = 0;
    if (i < state->count && state->bounds[2 * i] == pc && state->bounds[2 * i + 1] - pc == size) {
        state->entered = i + 1;
        return;
    }
    hook->callback(engine, pc, size, 0);
}

BEAST_EXPORT void beastChainCode(void *engine, uint64_t pc, uint32_t size, void *data) {
    ChainHook *hook = data;
    ChainState *state = hook->state;
    if (state->countPlan) {
        const CountPlan *plan = state->countPlan;
        uint32_t i = state->consumed;
        if (i < state->allowance && i < plan->length && pc == state->nextPC && size == plan->widths[i]) {
            if (i && (plan->stores & ((uint64_t)1 << (i - 1)))) {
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
