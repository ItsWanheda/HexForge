#include <stdint.h>
#include <stdio.h>

#if defined(_WIN32)
#define HEXFORGE_EXPORT __declspec(dllexport)
#else
#define HEXFORGE_EXPORT __attribute__((visibility("default")))
#endif

volatile uint32_t hexforge_fixture_word = UINT32_C(0x48465831);

HEXFORGE_EXPORT uint32_t hexforge_fixture_transform(uint32_t input) {
    return (input ^ hexforge_fixture_word) + UINT32_C(0x10203040);
}

int main(int argc, char **argv) {
    const uint32_t value = hexforge_fixture_transform((uint32_t)argc);
    const int written = printf("HexForge native format fixture: %08x\n", value);
    (void)argv;
    return written < 0 ? 1 : 0;
}
