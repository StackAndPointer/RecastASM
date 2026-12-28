// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: AGPL-3.0-or-later
#include "../../third_party/ddisasm/src/gtirb-decoder/format/PeStructureEvidence.h"
#include <cassert>
#include <cstring>
#include <map>
#include "legacy-policy.h"

int main()
{
    constexpr uint64_t Base = 0x400000;
    uint8_t Text[256]{}, Data[256]{}, Const[512]{};
    pe_evidence::Image Pe{Base, 4, false, {{Base + 0x1000, Text, sizeof Text, true, false},
                                    {Base + 0x2000, Data, sizeof Data, false, true},
                                    {Base + 0x3000, Const, sizeof Const, false, false}}};
    auto score = [&]() {
        std::map<uint64_t, int> Scores;
        Pe.analyze([&](const pe_evidence::Image::Evidence& E) {
            Scores[E.Site] = legacyScore(E.Reason);
        });
        return Scores;
    };
    auto put = [](uint8_t* P, uint32_t Value) { std::memcpy(P, &Value, 4); };
    put(Const, 0x403040);
    put(Const + 4, 0x401020);
    put(Const + 8, 0x401030);
    put(Const + 12, 0x402010);
    put(Const + 0x4c, 0x402000);
    put(Const + 0x50, 0x403070);
    put(Const + 0x78, 1);
    put(Const + 0x7c, 0x403090);
    assert(score().empty()); // missing type name
    put(Data + 8, 0x56413f2e);
    auto Vtable = score();
    assert(Vtable.size() == 2 && Vtable[0x403004] > 0 && Vtable[0x403008] > 0);
    Pe.Regions.push_back({0x636200, Text, sizeof Text, true, false});
    std::memcpy(Const + 8, "abc\0another", 12);
    assert(!score().count(0x403008)); // printable final slot starts a string pool
    Pe.HasRelocations = true;
    assert(score()[0x403008] > 0);
    Pe.HasRelocations = false;
    std::memcpy(Const + 4, "abc\0another", 12);
    assert(score()[0x403004] > 0); // never discount the first method
    put(Const + 0x78, 0xffffffff);
    assert(score().empty()); // truncated base class array
    put(Const + 0x100, 0x19930522);
    put(Const + 0x104, 2);
    put(Const + 0x108, 0x403130);
    put(Const + 0x130, 0xffffffff);
    put(Const + 0x134, 0x401020);
    put(Const + 0x138, 1);
    assert(score().empty()); // invalid self-loop on last unwind state
    put(Const + 0x138, 0);
    assert(score()[0x403134] > 0);

    // Two handlers for one try: a typed catch followed by catch(...).
    put(Data, 0x403000);
    std::memcpy(Data + 8, ".?AVExample@@", 14);
    put(Const + 0x10c, 1);
    put(Const + 0x110, 0x403150);
    put(Const + 0x158, 1);
    put(Const + 0x15c, 2);
    put(Const + 0x160, 0x403170);
    put(Const + 0x174, 0x402000);
    put(Const + 0x17c, 0x401020);
    put(Const + 0x180, 0x40);
    put(Const + 0x18c, 0x401030);
    assert(score()[0x40317c] > 0 && score()[0x40318c] > 0);
    put(Data + 4, 1);
    assert(!score().count(0x40318c)); // corrupt type invalidates both handlers
    put(Data + 4, 0);
    std::memcpy(Data + 8, ".H", 3);
    assert(score()[0x40317c] > 0);
    Pe.analyze([](const pe_evidence::Image::Evidence& E) {
        if(E.Site == 0x40318c)
            assert(E.Owner == 0x403170 && E.Value == 0x401030 && E.Size == 4 &&
                   !std::strcmp(E.Reason, "msvc-catch"));
    });
    put(Const + 0x18c, 0x402010);
    assert(!score().count(0x40317c)); // last handler is not executable
    put(Const + 0x18c, 0x401030);
    put(Const + 0x180, 0);
    assert(!score().count(0x40317c)); // missing catch-all flag
    put(Const + 0x180, 0x40);
    put(Const + 0x158, 2);
    assert(!score().count(0x40317c)); // invalid state interval
    put(Const + 0x158, 1);
    put(Const + 0x10c, 2);
    assert(!score().count(0x40317c)); // malformed second try invalidates both

    put(Const + 0x1c0, 0xfffffffe);
    put(Const + 0x1c8, 0xfffffff0);
    put(Const + 0x1d0, 0xfffffffe);
    put(Const + 0x1d8, 0x401020);
    put(Const + 0x1e0, 0x401030);
    put(Const + 0x1e4, 0x401040);
    auto Scopes = score();
    assert(!Scopes.count(0x4031d4) && Scopes[0x4031d8] > 0 &&
           Scopes[0x4031e0] > 0 && Scopes[0x4031e4] > 0);
    put(Const + 0x1d4, 0x402010);
    assert(!score().count(0x4031d8) && !score().count(0x4031e4));

    Pe.Regions.push_back({0x404000, Text, sizeof Text, true, false});
    put(Data, 0x403000);
    std::memcpy(Data + 8, ".?AVd@@", 8);
    assert(score()[0x40200c] < 0);
    put(Data + 4, 1);
    assert(!score().count(0x40200c)); // malformed TypeDescriptor
    put(Data + 0x50, 0x40);
    assert(!score().count(0x40204e)); // image header, not a section
    Pe.Regions.push_back({0x410000, Text, sizeof Text, true, false});
    put(Data + 0x50, 0x41);
    assert(score()[0x40204e] < 0);
    Pe.HasRelocations = true;
    assert(!score().count(0x40204e));
    Pe.Regions[2].Size = 3;
    assert(score().empty());

    uint8_t Crt[48]{};
    Pe.Regions.push_back({0x405000, Crt, sizeof Crt, false, false});
    put(Crt + 4, 0x401020);
    put(Crt + 16, 0x401030);
    put(Crt + 28, 0x401040);
    put(Crt + 40, 0x401050);
    assert(score().empty()); // no IAT anchor
    Pe.IatEnd = 0x405000;
    assert(score().size() == 4);
    put(Crt + 40, 0x402000);
    assert(score().empty()); // invalid terminator target invalidates all four arrays
    put(Crt + 40, 0x401050);
    Pe.Regions.back().Size--;
    assert(score().empty()); // truncated closing sentinel

    uint8_t Strings[] = "doc.abc\0\0\0\0\0a\0b\0c\0d\0\0\0";
    Pe.Regions.push_back({0x620000, nullptr, 0, false, true, 0x10000});
    Pe.Regions.push_back({0x406000, Strings, sizeof Strings, false, false});
    assert(score().empty()); // relocations take precedence
    Pe.HasRelocations = false;
    assert(score()[0x406004] < 0 && score()[0x40600c] < 0);
    Pe.Regions.back().Size = 21;
    assert(!score().count(0x40600c)); // truncated wide terminator
    Strings[3] = 0;
    assert(!score().count(0x406004)); // isolated three-character slot
    Strings[3] = '.';
    Pe.Regions.back().Writable = true;
    assert(!score().count(0x406004));
}
