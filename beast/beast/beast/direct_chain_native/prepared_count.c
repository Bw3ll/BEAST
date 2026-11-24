#include <stdint.h>
#ifdef _WIN32
#define EXPORT __declspec(dllexport)
#else
#define EXPORT __attribute__((visibility("default")))
#endif

typedef struct CountState CountState;
typedef struct CountPlan CountPlan;
typedef struct CountSite CountSite;
typedef int (*BeginCount)(void *, CountState *, const CountPlan *, CountSite *, const uint8_t *, uint32_t);

typedef struct {
    BeginCount begin;
    CountState *state;
    const CountPlan *plan;
    const uint8_t *bytes;
} CountArguments;

EXPORT uint32_t beastCountArgumentsSize(void) {
    return (uint32_t)sizeof(CountArguments);
}

#if defined(_WIN32) && (defined(__GNUC__) || defined(__clang__))
static uint32_t (*const countArgumentsSizeAddress)(void) __attribute__((used)) = beastCountArgumentsSize;
#endif

EXPORT int beastBeginPreparedCount(void *engine, CountArguments *args, uint32_t allowance) {
    return args->begin(engine, args->state, args->plan, (CountSite *)(args + 1), args->bytes, allowance);
}
