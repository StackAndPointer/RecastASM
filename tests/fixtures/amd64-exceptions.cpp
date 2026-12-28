// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: MIT

#include <windows.h>

static volatile unsigned events;
static constexpr DWORD test_exception = 0xE0000037;

struct Cleanup {
    ~Cleanup() { events = events | 1; }
};

__declspec(noinline) static void throw_value(int value) {
    Cleanup cleanup;
    if (value != 0)
        throw value;
}

__declspec(noinline) static int catch_cpp() {
    try {
        throw_value(7);
    } catch (int value) {
        return value;
    }
    return -1;
}

__declspec(noinline) static void raise_seh() {
    __try {
        RaiseException(test_exception, 0, 0, nullptr);
    } __finally {
        if (AbnormalTermination())
            events = events | 2;
    }
}

__declspec(noinline) static int catch_seh() {
    __try {
        raise_seh();
    } __except (GetExceptionCode() == test_exception
                    ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
        return 5;
    }
    return -1;
}

int main() {
    const int cpp = catch_cpp();
    const int seh = catch_seh();
    return cpp == 7 && seh == 5 && events == 3 ? 37 : 99;
}
