// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: MIT

#include <cstdint>

// Keep two distinct public virtual methods and their table in the linked
// image. The exported constructor wrapper prevents whole-program elimination.
struct EntrySample {
    virtual int first(int n);
    virtual int second(int n);
};

int EntrySample::first(int n) { return n + 41; }
int EntrySample::second(int n) { return n ^ 73; }

extern "C" __declspec(dllexport) EntrySample* make_sample() {
    static EntrySample sample;
    return &sample;
}

extern "C" __declspec(dllexport) __declspec(noinline) int framed_sample(int n) {
    volatile int stack[64];
    stack[0] = n + 3;
    stack[63] = n - 4;
    return stack[0] ^ stack[63];
}

#pragma section(".text$calibration", execute, read)
// Opcode-shaped bytes are data by construction, even in an executable
// section. The relocation and callable neighbors do not make this a function.
extern "C" __declspec(dllexport) __declspec(allocate(".text$calibration"))
    extern const unsigned char nonentry_bytes[] = {0x31, 0xc0, 0xc3, 0xcc};
extern "C" __declspec(dllexport)
    extern const std::uintptr_t mixed_addresses[] = {
        reinterpret_cast<std::uintptr_t>(&framed_sample),
        reinterpret_cast<std::uintptr_t>(nonentry_bytes),
    };

int main(int argc, char**) {
    return make_sample()->first(argc) + make_sample()->second(argc);
}
