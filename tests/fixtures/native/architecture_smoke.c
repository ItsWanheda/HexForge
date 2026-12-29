typedef unsigned int hexforge_u32;

volatile hexforge_u32 hexforge_arch_global = 0x13579BDFU;
volatile hexforge_u32 hexforge_arch_table[4] = {
    0x10203040U,
    0x21314151U,
    0x32425262U,
    0x43536373U,
};

__attribute__((noinline, used, visibility("default")))
hexforge_u32 hexforge_arch_transform(hexforge_u32 value) {
    return value + hexforge_arch_global;
}

__attribute__((noinline, used, visibility("default")))
hexforge_u32 hexforge_arch_dispatch(
    hexforge_u32 (*callback)(hexforge_u32),
    hexforge_u32 value
) {
    if (callback == 0) {
        return value ^ hexforge_arch_table[0];
    }
    return callback(value) + hexforge_arch_table[1];
}
