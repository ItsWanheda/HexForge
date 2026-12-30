#include <stdint.h>

#if defined(_MSC_VER)
#define HEXFORGE_CORPUS_EXPORT __declspec(dllexport)
#define HEXFORGE_CORPUS_NOINLINE __declspec(noinline)
#else
#define HEXFORGE_CORPUS_EXPORT __attribute__((visibility("default"), used))
#define HEXFORGE_CORPUS_NOINLINE __attribute__((noinline, used))
#endif

HEXFORGE_CORPUS_EXPORT volatile uint32_t hexforge_regression_global =
    UINT32_C(0x6A31C59D);

HEXFORGE_CORPUS_EXPORT const char hexforge_regression_marker[] =
    "HexForge D9.8 independently labelled regression corpus";

HEXFORGE_CORPUS_EXPORT HEXFORGE_CORPUS_NOINLINE uint32_t
hexforge_regression_leaf(uint32_t value) {
    return value ^ hexforge_regression_global;
}

HEXFORGE_CORPUS_EXPORT HEXFORGE_CORPUS_NOINLINE uint32_t
hexforge_regression_caller(uint32_t value) {
    volatile const char *marker = hexforge_regression_marker;
    return hexforge_regression_leaf(value) +
        (uint8_t)marker[value & UINT32_C(7)];
}

int main(void) {
    return (int)(hexforge_regression_caller(UINT32_C(0x2A)) & UINT32_C(0xFF));
}
