// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: MIT

#include <cstdio>

struct Operation
{
    virtual int apply(int x) const = 0;
    virtual int bias() const = 0;
};

struct Twice final : Operation
{
    int apply(int x) const override { return 2 * x; }
    int bias() const override { return 3; }
};

struct Square final : Operation
{
    int apply(int x) const override { return x * x; }
    int bias() const override { return 5; }
};

__declspec(noinline) int dispatch(const Operation& op, int x)
{
    return op.apply(x) + op.bias();
}

volatile unsigned values[] = {1, 2, 3, 0x40, 0x40, 0x40, 7, 8, 9};

__declspec(noinline) int handle(int selector)
{
    try
    {
        if(selector == 1)
            throw selector;
        throw "other";
    }
    catch(int n)
    {
        return n;
    }
    catch(...)
    {
        return 2;
    }
}

int main(int argc, char**)
{
    if(handle(argc) != (argc == 1 ? 1 : 2))
        return 1;
    Twice twice;
    Square square;
    const Operation* op = argc == 1 ? static_cast<Operation*>(&twice) : &square;
    std::printf("%d %u\n", dispatch(*op, 7), values[argc % 9]);
    return 0;
}
