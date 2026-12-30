#include <stdint.h>
#include <stdio.h>

#if defined(_WIN32)
#define HEXFORGE_EXPORT __declspec(dllexport)
#else
#define HEXFORGE_EXPORT __attribute__((visibility("default")))
#endif

typedef uint32_t (*hexforge_transform_fn)(uint32_t);

HEXFORGE_EXPORT volatile uint32_t hexforge_fixture_word = UINT32_C(0x48465831);
HEXFORGE_EXPORT const uint32_t hexforge_fixture_table[4] = {
    UINT32_C(0x10203040),
    UINT32_C(0x21314151),
    UINT32_C(0x32425262),
    UINT32_C(0x43536373),
};
HEXFORGE_EXPORT volatile uint32_t *hexforge_fixture_pointer = &hexforge_fixture_word;

HEXFORGE_EXPORT uint32_t hexforge_fixture_transform(uint32_t input) {
    return (input ^ hexforge_fixture_word) + UINT32_C(0x10203040);
}

HEXFORGE_EXPORT uint32_t hexforge_fixture_dispatch(uint32_t input) {
    switch (input & 3U) {
    case 0:
        return hexforge_fixture_transform(input);
    case 1:
        return input + hexforge_fixture_table[1];
    case 2:
        return input ^ hexforge_fixture_table[2];
    default:
        return input - hexforge_fixture_table[3];
    }
}

HEXFORGE_EXPORT uint32_t hexforge_fixture_invoke(
    uint32_t input,
    hexforge_transform_fn callback
) {
    return callback == 0 ? 0 : callback(input);
}

#ifndef HEXFORGE_LIBRARY_ONLY
int main(int argc, char **argv) {
    hexforge_transform_fn callback = hexforge_fixture_transform;
    const uint32_t dispatched = hexforge_fixture_dispatch((uint32_t)argc);
    const uint32_t value = hexforge_fixture_invoke(dispatched, callback);
    const int written = printf("HexForge native format fixture: %08x\n", value);
    (void)argv;
    return written < 0 ? 1 : 0;
}
#endif
