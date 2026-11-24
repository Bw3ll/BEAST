#include <stdint.h>
#ifdef _WIN32
#define EXPORT __declspec(dllexport)
#else
#define EXPORT __attribute__((visibility("default")))
#endif
typedef struct {
    void *(*tupleItem)(void *, intptr_t);
    void *(*capsule)(void *, const char *);
    void *(*attribute)(void *, void *);
    int (*optionalAttribute)(void *, void *, void **);
    int (*truth)(void *);
    void (*release)(void *);
    void (*retain)(void *);
} PythonAPI;

static PythonAPI py;
enum { SUSPEND, WAIT, APC, FRAMES, SPECIAL, FILE_READ, SERVICE, WINDOW, PROCESS_PENDING, PROCESS_THREADS, FIELD_COUNT };
typedef struct {
    void *no, *yes, *none;
    void *names[FIELD_COUNT];
} Fields;

/* A CPython builtin enters with the GIL. Read the current owners using the
   ordinary Python attribute protocol, including descriptors and __getattr__.
   Optional lookup distinguishes a missing attribute from an actual error. */
static void *live(void *context, void *const *args, intptr_t count) {
    Fields *f = py.capsule(py.tupleItem(context, 0), 0);
    if (!f) return 0;
    void *result = f->no;
    if (count == 2) {
        for (int i = SUSPEND; i < FIELD_COUNT; ++i) {
            void *owner = args[i >= PROCESS_PENDING];
            void *value = 0;
            if (i >= FILE_READ) {
                int found = py.optionalAttribute(owner, f->names[i], &value);
                if (found < 0) return 0;
                if (!found) continue;
            } else {
                value = py.attribute(owner, f->names[i]);
                if (!value) return 0;
            }
            int active = 0;
            if (i == FILE_READ) active = value != f->none;
            else if (value != f->no && value != f->none) active = py.truth(value);
            py.release(value);
            if (active < 0) return 0;
            if (active) goto done;
        }
        result = f->yes;
    }
done:
    py.retain(result);
    return result;
}

typedef struct {
    const char *name;
    void *(*call)(void *, void *const *, intptr_t);
    int flags;
    const char *doc;
} Method;

EXPORT void *beastLiveBatchMethod(const PythonAPI *functions, unsigned bytes) {
    static Method method = {"batchFieldsClear", live, 0x0080, 0};
    if (bytes != sizeof(Fields)) return 0;
    py = *functions;
    return &method;
}
