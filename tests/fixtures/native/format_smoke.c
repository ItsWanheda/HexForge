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

#if defined(_MSC_VER)
#define HEXFORGE_NOINLINE __declspec(noinline)
#else
#define HEXFORGE_NOINLINE __attribute__((noinline))
#endif

HEXFORGE_EXPORT const char hexforge_fixture_reference_string[] =
    "HexForge D9.6 reference resolution fixture";

HEXFORGE_EXPORT HEXFORGE_NOINLINE uint32_t hexforge_fixture_indirect_data_read(
    uint32_t index
) {
    volatile uint32_t *loaded_pointer = hexforge_fixture_pointer;
    const volatile char *marker = hexforge_fixture_reference_string;
    return *loaded_pointer ^ (uint8_t)marker[index & 15U];
}

HEXFORGE_EXPORT HEXFORGE_NOINLINE uint32_t hexforge_fixture_branch_loop(uint32_t input) {
    volatile uint32_t accumulator = input;
    for (uint32_t index = 0; index < (input & 7U); ++index) {
        if ((index & 1U) == 0U) {
            accumulator += index;
        } else {
            accumulator ^= index << 1U;
        }
    }
    return accumulator;
}

HEXFORGE_EXPORT HEXFORGE_NOINLINE uint32_t hexforge_fixture_switch_wide(uint32_t input) {
    switch (input & 7U) {
    case 0: return input + UINT32_C(0x11);
    case 1: return input ^ UINT32_C(0x22);
    case 2: return input + UINT32_C(0x33);
    case 3: return input ^ UINT32_C(0x44);
    case 4: return input + UINT32_C(0x55);
    case 5: return input ^ UINT32_C(0x66);
    case 6: return input + UINT32_C(0x77);
    default: return input ^ UINT32_C(0x88);
    }
}

HEXFORGE_EXPORT HEXFORGE_NOINLINE uint32_t hexforge_fixture_tail_candidate(uint32_t input) {
    return hexforge_fixture_transform(input);
}

#ifndef HEXFORGE_LIBRARY_ONLY
int main(int argc, char **argv) {
    hexforge_transform_fn callback = hexforge_fixture_transform;
    const uint32_t input = (uint32_t)argc;
    const uint32_t dispatched = hexforge_fixture_dispatch(input);
    const uint32_t branched = hexforge_fixture_branch_loop(input);
    const uint32_t switched = hexforge_fixture_switch_wide(input);
    const uint32_t tailed = hexforge_fixture_tail_candidate(input);
    const uint32_t indirect_data = hexforge_fixture_indirect_data_read(input);
    const uint32_t value = hexforge_fixture_invoke(
        dispatched ^ branched ^ switched ^ tailed ^ indirect_data, callback
    );
    const int written = printf("%s: %08x\n", hexforge_fixture_reference_string, value);
    (void)argv;
    return written < 0 ? 1 : 0;
}
#endif
