typedef intptr_t LoopSize;
typedef struct {
    void *(*typeOf)(void *);
    void (*decref)(void *);
    void *(*dictGet)(void *, void *);
    int (*dictSet)(void *, void *, void *);
    int (*dictDelete)(void *, void *);
    LoopSize (*dictSize)(void *);
    int (*dictNext)(void *, LoopSize *, void **, void **);
    LoopSize (*tupleSize)(void *);
    void *(*tupleGet)(void *, LoopSize);
    void *(*tupleNew)(LoopSize);
    int (*tupleSet)(void *, LoopSize, void *);
    uint64_t (*integerValue)(void *);
    void *(*integerNew)(uint64_t);
    void *(*errorOccurred)(void);
    void (*clearError)(void);
    void (*incref)(void *);
} LoopPython;

typedef struct {
    LoopPython py;
    void *dictType, *tupleType, *integerType;
    void *startName, *endName, *totalName, *stagnantName, *registersName;
    int (*readRegisters)(void *, const int *, void **, int);
    int registers[16];
    uint32_t count, width, armed, pending;
    uint64_t previous[16], current[16];
    uint64_t total, stagnant, limit, hard;
    void *states, *key, *state;
    uint64_t arms, declines, taken, exits, snapshots, thresholdFallbacks, publishes;
    void *cachedRegs;
} LoopStep;

static int stepType(LoopStep *step, void *object, void *expected) {
    void *type;
    int result;
    if (!object) return 0;
    type = step->py.typeOf(object);
    if (!type) return 0;
    result = type == expected;
    step->py.decref(type);
    return result;
}

static int stepInteger(LoopStep *step, void *object, uint64_t *value) {
    if (!stepType(step, object, step->integerType)) return 0;
    *value = step->py.integerValue(object);
    return !step->py.errorOccurred();
}

BEAST_EXPORT uint32_t beastLoopStepSize(void) { return sizeof(LoopStep); }

BEAST_EXPORT void beastClearLoopStep(LoopStep *step) {
    if (step->cachedRegs) step->py.decref(step->cachedRegs);
    step->cachedRegs = 0;
}

BEAST_EXPORT int beastArmLoopStep(LoopStep *step, void *states, void *key, uint64_t limit, uint64_t hard) {
    void *state, *previous, *entry, *item;
    uint64_t address, target, start, end, total, stagnant;
    LoopSize position = 0;
    uint32_t i;
    step->armed = 0;
    if (step->pending || step->count != (step->width == 4 ? 8 : 16)) return -1;
    if (!stepType(step, states, step->dictType) || !stepType(step, key, step->tupleType) || step->py.tupleSize(key) != 2) goto decline;
    if (!stepInteger(step, step->py.tupleGet(key, 0), &address) || !stepInteger(step, step->py.tupleGet(key, 1), &target) || target > address) goto decline;
    state = step->py.dictGet(states, key);
    if (!stepType(step, state, step->dictType)) goto decline;
    if (!stepInteger(step, step->py.dictGet(state, step->startName), &start) || !stepInteger(step, step->py.dictGet(state, step->endName), &end) || start != target || end != address) goto decline;
    if (!stepInteger(step, step->py.dictGet(state, step->totalName), &total) || !stepInteger(step, step->py.dictGet(state, step->stagnantName), &stagnant) || total == UINT64_MAX || stagnant == UINT64_MAX) goto decline;
    if (((total + 1) & 63) == 0 || (hard && total + 1 >= hard)) goto decline;
    previous = step->py.dictGet(state, step->registersName);
    if (!previous) goto decline;
    if (previous != step->cachedRegs && (!stepType(step, previous, step->tupleType) || step->py.tupleSize(previous) != (LoopSize)step->count)) goto decline;
    while (step->py.dictSize(states) > 1 && step->py.dictNext(states, &position, &entry, &item)) {
        if (item == state) continue;
        if (!stepType(step, item, step->dictType) || !stepInteger(step, step->py.dictGet(item, step->startName), &start) || !stepInteger(step, step->py.dictGet(item, step->endName), &end)) goto decline;
        if (start <= address && address <= end && !(start <= target && target <= end)) goto decline;
    }
    if (previous != step->cachedRegs) {
        uint64_t values[16];
        for (i = 0; i < step->count; ++i)
            if (!stepInteger(step, step->py.tupleGet(previous, i), &values[i])) goto decline;
        step->py.incref(previous);
        if (step->cachedRegs) step->py.decref(step->cachedRegs);
        step->cachedRegs = previous;
        for (i = 0; i < step->count; ++i) step->previous[i] = values[i];
    }
    step->states = states; step->key = key; step->state = state;
    step->total = total; step->stagnant = stagnant; step->limit = limit; step->hard = hard;
    step->armed = 1; step->arms++;
    return 1;
decline:
    step->py.clearError(); step->declines++;
    return 0;
}

static int beastStepLoop(void *engine, LoopStep *step, int taken) {
    void *values[16];
    uint32_t i;
    uint64_t stagnant;
    int same = 1;
    if (!step || !step->armed || step->pending) return 0;
    if (!taken) {
        step->pending = 2; step->armed = 0; step->exits++;
        return 1;
    }
    for (i = 0; i < step->count; ++i) {
        step->current[i] = 0; values[i] = &step->current[i];
    }
    if (step->readRegisters(engine, step->registers, values, step->count)) return 0;
    step->snapshots++;
    for (i = 0; i < step->count; ++i) {
        if (step->width == 4) step->current[i] &= UINT32_MAX;
        if (step->current[i] != step->previous[i]) same = 0;
    }
    stagnant = same ? step->stagnant + 1 : 0;
    if (step->limit && stagnant >= step->limit) {
        step->thresholdFallbacks++;
        return 0;
    }
    step->total++; step->stagnant = stagnant;
    step->pending = 1; step->armed = 0; step->taken++;
    return 1;
}

BEAST_EXPORT int beastPublishLoopStep(LoopStep *step) {
    void *regs = 0, *total = 0, *stagnant = 0, *item;
    uint32_t i;
    int result = 0;
    if (!step->pending) return 0;
    if (step->py.dictGet(step->states, step->key) != step->state) return -2;
    if (step->pending == 2) {
        result = step->py.dictDelete(step->states, step->key);
    } else {
        regs = step->py.tupleNew(step->count);
        total = step->py.integerNew(step->total);
        stagnant = step->py.integerNew(step->stagnant);
        if (!regs || !total || !stagnant) { result = -1; goto done; }
        for (i = 0; i < step->count; ++i) {
            item = step->py.integerNew(step->current[i]);
            if (!item || step->py.tupleSet(regs, i, item)) { result = -1; goto done; }
        }
        if (step->py.dictSet(step->state, step->totalName, total) || step->py.dictSet(step->state, step->stagnantName, stagnant) || step->py.dictSet(step->state, step->registersName, regs)) result = -1;
        if (!result) {
            step->py.incref(regs);
            if (step->cachedRegs) step->py.decref(step->cachedRegs);
            step->cachedRegs = regs;
            for (i = 0; i < step->count; ++i) step->previous[i] = step->current[i];
        }
    }
done:
    if (regs) step->py.decref(regs);
    if (total) step->py.decref(total);
    if (stagnant) step->py.decref(stagnant);
    if (!result) { step->pending = 0; step->publishes++; }
    return result;
}

static int beastStepRepeatedLoop(void *engine, LoopStep *step, int taken) {
    void *values[16];
    uint64_t current[16] = {0}, stagnant;
    uint32_t i;
    int same = 1;
    if (!step || !step->armed || step->pending > 1) return 0;
    if (!taken) {
        step->pending = 2; step->armed = 0; step->exits++;
        return 1;
    }
    if (step->total == UINT64_MAX || step->stagnant == UINT64_MAX || ((step->total + 1) & 63) == 0 ||
            (step->hard && step->total + 1 >= step->hard)) return 0;
    for (i = 0; i < step->count; ++i) values[i] = &current[i];
    if (step->readRegisters(engine, step->registers, values, step->count)) return 0;
    step->snapshots++;
    for (i = 0; i < step->count; ++i) {
        if (step->width == 4) current[i] &= UINT32_MAX;
        if (current[i] != step->previous[i]) same = 0;
    }
    stagnant = same ? step->stagnant + 1 : 0;
    if (step->limit && stagnant >= step->limit) {
        step->thresholdFallbacks++;
        return 0;
    }
    for (i = 0; i < step->count; ++i) step->current[i] = step->previous[i] = current[i];
    step->total++; step->stagnant = stagnant;
    step->pending = 1; step->taken++;
    return 1;
}
