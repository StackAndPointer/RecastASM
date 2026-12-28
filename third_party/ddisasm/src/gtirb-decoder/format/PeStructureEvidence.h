// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

#include <cstddef>
#include <cstdint>
#include <limits>
#include <vector>

// Additional PE evidence for symbolization.dl. Never assert code, a block or a
// symbolic expression: the Datalog analysis must independently accept the target.
// The msvc-* reason strings are wire identifiers shared with existing exports.
namespace pe_evidence
{
    struct Region
    {
        uint64_t Start;
        const uint8_t* Bytes;
        uint64_t Size;
        bool Executable;
        bool Writable;
        uint64_t VirtualSize = 0; // May include zero-fill. Never use to read Bytes.

        bool contains(uint64_t Address, uint64_t Count) const
        {
            return Address >= Start && Count <= Size && Address - Start <= Size - Count;
        }
    };

    class Image
    {
    public:
        uint64_t Base;
        unsigned Width;
        bool HasRelocations;
        std::vector<Region> Regions;
        uint64_t IatEnd = 0;

        struct Evidence
        {
            uint64_t Site;
            uint64_t Owner;
            uint64_t Value;
            unsigned Size;
            const char* Reason;
        };

        template <typename Emit>
        void analyze(Emit EmitEvidence) const
        {
            if(Width != 4 && Width != 8)
                return;
            auto Point = [&](uint64_t Site, unsigned Size, const char* Reason,
                             uint64_t Owner) {
                if(const auto* P = data(Site, Size))
                    EmitEvidence(Evidence{Site, Owner, read(P, Size), Size, Reason});
            };
            crtTables(Point);
            for(const auto& R : Regions)
            {
                if(R.Executable || R.Size < Width ||
                   R.Start > std::numeric_limits<uint64_t>::max() - R.Size)
                    continue;
                const auto End = R.Start + R.Size;
                if(Width == 4 && !R.Writable && !HasRelocations)
                    stringLiterals(R, Point);
                for(uint64_t A = R.Start + ((4 - R.Start % 4) % 4); A <= End - 4; A += 4)
                {
                    const auto Value = read(R.Bytes + (A - R.Start), 4);
                    if(R.Writable)
                    {
                        // An x86 pointer inferred two bytes into a row of DWORDs
                        // may simply join the high and low halves of two integers.
                        if(Width == 4 && !HasRelocations && Value <= 0xffff &&
                           scalarRow(R, A))
                            Point(A + 2, Width, "msvc-split-integers", A);
                        if(A % Width == 0 && R.contains(A, Width * 2 + 4) &&
                           read(R.Bytes + (A - R.Start) + Width, Width) == 0)
                            typeName(R, A, Point);
                        continue;
                    }
                    if(A % Width == 0 && R.contains(A, Width * 2) &&
                       locator(read(R.Bytes + (A - R.Start), Width)))
                    {
                        // Only walk consecutive executable entries after a complete
                        // object locator. The following object may be a string.
                        for(auto Slot = A + Width; Slot <= End - Width; Slot += Width)
                        {
                            const auto Target = read(R.Bytes + (Slot - R.Start), Width);
                            if(!code(Target))
                                break;
                            // A printable final x86 slot followed by another string
                            // may start a string pool. Leave ambiguous tails to Datalog.
                            if(Width == 4 && Slot != A + Width && !HasRelocations &&
                               Target % 4 && stringPool(R, Slot))
                                break;
                            Point(Slot, Width, "msvc-vftable", A + Width);
                        }
                    }
                    if(Width != 4)
                        continue;
                    if((Value & 0x1fffffff) >= 0x19930520 &&
                       (Value & 0x1fffffff) <= 0x19930522 && R.contains(A, 28))
                    {
                        if(unwind(A, Point))
                            catches(A, Point);
                    }
                    if(Value == 0xfffffffe && R.contains(A, 28))
                        scopes(R, A, Point);
                }
            }
        }

    private:
        // MSVC places XC, XI, XP and XT in order after the IAT and a small
        // optional guard-pointer area. Each array owns two null sentinels.
        template <typename Emit>
        void crtTables(Emit& Point) const
        {
            if(!IatEnd || IatEnd % Width)
                return;
            const auto* R = find(IatEnd, Width);
            if(!R || R->Writable || R->Executable)
                return;
            const auto* P = R->Bytes + (IatEnd - R->Start);
            const auto Limit = (R->Size - (IatEnd - R->Start)) / Width;
            const auto slot = [&](uint64_t I) { return read(P + I * Width, Width); };
            const char* const Names[] = {"msvc-crt-xc", "msvc-crt-xi",
                                         "msvc-crt-xp", "msvc-crt-xt"};
            for(uint64_t Start = 0; Start < 16 && Start + 10 <= Limit; ++Start)
            {
                if(slot(Start) || !code(slot(Start + 1)))
                    continue;
                uint64_t Begin[4], End[4], I = Start;
                unsigned Table = 0;
                for(; Table < 4; ++Table)
                {
                    if(I >= Limit || slot(I))
                        break;
                    Begin[Table] = I++;
                    while(I < Limit && I - Start < 8192 && code(slot(I)))
                        ++I;
                    if(I >= Limit || slot(I) || (Table < 2 && I == Begin[Table] + 1))
                        break;
                    End[Table] = I++;
                }
                if(Table != 4)
                    continue;
                for(unsigned T = 0; T < 4; ++T)
                    for(auto J = Begin[T] + 1; J < End[T]; ++J)
                        Point(IatEnd + J * Width, Width, Names[T], IatEnd + Begin[T] * Width);
                return;
            }
        }

        static uint64_t read(const uint8_t* P, unsigned N)
        {
            uint64_t V = 0;
            for(unsigned I = 0; I < N; ++I)
                V |= uint64_t(P[I]) << (8 * I);
            return V;
        }

        const Region* find(uint64_t A, uint64_t N = 1) const
        {
            for(const auto& R : Regions)
                if(R.contains(A, N))
                    return &R;
            return nullptr;
        }

        bool code(uint64_t A) const
        {
            const auto* R = find(A);
            return R && R->Executable;
        }

        static bool printable(uint8_t C) { return C >= 0x20 && C <= 0x7e; }

        bool mapped(uint64_t A) const
        {
            for(const auto& R : Regions)
                if(A >= R.Start && A - R.Start < (R.VirtualSize ? R.VirtualSize : R.Size))
                    return true;
            return false;
        }

        // Optimized copies load strings a DWORD at a time. Those data accesses
        // can otherwise make a suffix or pair of wide characters look like a VA.
        template <typename Emit>
        void stringLiterals(const Region& R, Emit& Point) const
        {
            const auto* P = R.Bytes;
            for(unsigned Step : {1u, 2u})
            {
                uint64_t I = (4 - R.Start % 4) % 4;
                while(I <= R.Size - 4)
                {
                    const auto Begin = I;
                    while(I <= R.Size - Step && printable(P[I]) &&
                          (Step == 1 || !P[I + 1]))
                        I += Step;
                    const auto Length = I - Begin;
                    if(I <= R.Size - Step && !read(P + I, Step))
                    {
                        if(Step == 1 && Length >= 7 && Length % 4 == 3 &&
                           mapped(read(P + I - 3, 4)))
                            Point(R.Start + I - 3, 4, "msvc-ascii-tail", R.Start + Begin);
                        if(Step == 2 && Length >= 8)
                            for(auto J = Begin; J <= I - 4; J += 4)
                                if(mapped(read(P + J, 4)))
                                    Point(R.Start + J, 4, "msvc-utf16", R.Start + Begin);
                    }
                    I += 4 - (I - Begin) % 4;
                }
            }
        }

        static bool stringPool(const Region& R, uint64_t Slot)
        {
            const auto* P = R.Bytes + (Slot - R.Start);
            if(!printable(P[0]) || !printable(P[1]) || !printable(P[2]) || P[3])
                return false;
            const auto Remaining = R.Size - (Slot - R.Start);
            for(uint64_t I = 4; I < Remaining && I < 260; ++I)
                if(!printable(P[I]))
                    return I >= 10 && P[I] == 0;
            return false;
        }

        // A TypeDescriptor owns its complete decorated name. Its printable
        // suffix plus the NUL is not a pointer even if it falls inside .text.
        template <typename Emit>
        void typeName(const Region& R, uint64_t A, Emit& Point) const
        {
            const auto* P = R.Bytes + (A - R.Start);
            const auto Prefix = read(P + 2 * Width, 4);
            if((Prefix != 0x56413f2e && Prefix != 0x55413f2e) ||
               !data(read(P, Width), Width, true))
                return;
            const auto Remaining = R.Size - (A - R.Start);
            uint64_t I = 2 * Width + 4;
            while(I < Remaining && I < 4096 && printable(P[I]))
                ++I;
            if(I >= Remaining || I >= 4096 || P[I] || P[I - 2] != '@' || P[I - 1] != '@')
                return;
            for(uint64_t J = 2 * Width; J + Width <= I + 1; J += Width)
                if(find(read(P + J, Width)))
                    Point(A + J, Width, "msvc-type-name", A);
        }

        const uint8_t* data(uint64_t A, uint64_t N, bool ReadOnly = false) const
        {
            const auto* R = find(A, N);
            return R && !R->Executable && !(ReadOnly && R->Writable)
                       ? R->Bytes + (A - R->Start)
                       : nullptr;
        }

        bool locator(uint64_t A) const
        {
            if(A < Base || A % 4 != 0)
                return false;
            const bool Relative = Width == 8;
            auto* Col = data(A, Relative ? 24 : 20, true);
            if(!Col || read(Col, 4) != unsigned(Relative) ||
               (Relative && read(Col + 20, 4) != A - Base))
                return false;
            const auto Bias = Relative ? Base : 0;
            auto* Type = data(Bias + read(Col + 12, 4), 2 * Width + 4);
            auto* Hierarchy = data(Bias + read(Col + 16, 4), 16, true);
            if(!Type || !Hierarchy || read(Hierarchy, 4) != 0)
                return false;
            const auto Count = read(Hierarchy + 8, 4);
            const auto Name = read(Type + 2 * Width, 4);
            return (Name == 0x56413f2e || Name == 0x55413f2e) && // .?AV / .?AU
                   Count && data(Bias + read(Hierarchy + 12, 4), 4 * Count, true);
        }

        // FH3 FuncInfo: each unwind step goes to a strictly earlier state
        // (or -1). Validate the entire table before scoring any action.
        template <typename Emit>
        bool unwind(uint64_t A, Emit& Point) const
        {
            auto* Info = data(A, 28, true);
            if(!Info)
                return false;
            const auto Count = read(Info + 4, 4);
            const auto Map = read(Info + 8, 4);
            auto* Entries = data(Map, Count * 8, true);
            if(!Count || Count > 4096 || !Entries || Map % 4 != 0)
                return false;
            for(uint64_t I = 0; I < Count; ++I)
            {
                const auto State = read(Entries + 8 * I, 4);
                const auto Action = read(Entries + 8 * I + 4, 4);
                if((State != 0xffffffff && State >= I) || (Action && !code(Action)))
                    return false;
            }
            for(uint64_t I = 0; I < Count; ++I)
                if(read(Entries + 8 * I + 4, 4))
                    Point(Map + 8 * I + 4, 4, "msvc-unwind", Map);
            return true;
        }

        // Fundamental types such as int (.H) lack the .?A class prefix.
        bool catchType(uint64_t Type) const
        {
            const auto* R = find(Type, 11);
            if(Type % 4 || !R || R->Executable)
                return false;
            const auto* P = R->Bytes + (Type - R->Start);
            if(!data(read(P, 4), 4, true) || read(P + 4, 4) || P[8] != '.' ||
               (P[9] != '?' && P[9] != '_' && !(P[9] >= 'A' && P[9] <= 'Z')))
                return false;
            const auto Remaining = R->Size - (Type - R->Start);
            for(uint64_t I = 10; I < Remaining && I < 4096; ++I)
                if(!printable(P[I]))
                    return !P[I] && (P[9] != '?' || I > 12);
            return false;
        }

        // x86 FH3: try state intervals reference contiguous HandlerType arrays.
        // Buffer the sites so a malformed final entry invalidates the whole map.
        template <typename Emit>
        void catches(uint64_t A, Emit& Point) const
        {
            const auto* Info = data(A, 28, true);
            if(!Info)
                return;
            const auto States = read(Info + 4, 4);
            const auto Count = read(Info + 12, 4);
            const auto Map = read(Info + 16, 4);
            if(!Count || Count > States || States > 4096 || Map % 4)
                return;
            const auto* Tries = data(Map, Count * 20, true);
            if(!Tries)
                return;
            struct Handler
            {
                uint64_t Site;
                uint64_t Table;
            };
            std::vector<Handler> Sites;
            for(uint64_t I = 0; I < Count; ++I)
            {
                const auto* T = Tries + 20 * I;
                const auto High = read(T + 4, 4);
                const auto Last = read(T + 8, 4);
                const auto N = read(T + 12, 4);
                const auto Handlers = read(T + 16, 4);
                if(read(T, 4) > High || High >= Last || Last >= States || !N ||
                   N + Sites.size() > 4096 || Handlers % 4)
                    return;
                const auto* Entries = data(Handlers, N * 16, true);
                if(!Entries)
                    return;
                for(uint64_t J = 0; J < N; ++J)
                {
                    const auto* H = Entries + J * 16;
                    const auto Type = read(H + 4, 4);
                    if(!code(read(H + 12, 4)))
                        return;
                    if(Type ? !catchType(Type) : !(read(H, 4) & 0x40) || J + 1 != N)
                        return;
                    Sites.push_back({Handlers + 16 * J + 12, Handlers});
                }
            }
            for(const auto& H : Sites)
                Point(H.Site, 4, "msvc-catch", H.Table);
        }

        // EH4: no GS cookie, frame-relative EH cookie. A null filter
        // identifies a termination handler, not the end of the scope table.
        template <typename Emit>
        void scopes(const Region& R, uint64_t A, Emit& Point) const
        {
            const auto* Header = R.Bytes + (A - R.Start);
            const auto Cookie = read(Header + 8, 4);
            if(read(Header + 4, 4) || Cookie < 0xffff0000 || Cookie % 4 ||
               read(Header + 12, 4))
                return;
            for(unsigned I = 0; I < 256; ++I)
            {
                const auto S = A + 16 + 12 * I;
                if(!R.contains(S, 12))
                    break;
                const auto* Entry = R.Bytes + (S - R.Start);
                const auto Parent = read(Entry, 4);
                const auto Filter = read(Entry + 4, 4);
                if((Parent != 0xfffffffe && Parent >= I) ||
                   (Filter && !code(Filter)) || !code(read(Entry + 8, 4)))
                    break;
                if(Filter)
                    Point(S + 4, 4, "msvc-seh-filter", A);
                Point(S + 8, 4, Filter ? "msvc-seh-handler" : "msvc-finally", A);
            }
        }

        bool scalarRow(const Region& R, uint64_t A) const
        {
            if(!R.contains(A, 8))
                return false;
            const auto* P = R.Bytes + (A - R.Start);
            const auto Next = read(P + 4, 4);
            if(!Next || Next > 0xffff || !find(Next << 16))
                return false;
            // Require a run of at least six small DWORDs or three records
            // of the form {data pointer, small integer, consecutive ID}.
            if(A - R.Start >= 8 && R.contains(A, 16) && read(P - 8, 4) <= 0xffff &&
               read(P - 4, 4) <= 0xffff && read(P + 8, 4) <= 0xffff && read(P + 12, 4) <= 0xffff)
                return true;
            if(A - R.Start < 4 || !R.contains(A, 32))
                return false;
            for(unsigned I = 0; I < 3; ++I)
            {
                const auto* Item = P + 12 * I;
                if(!data(read(Item - 4, 4), 1, true) || read(Item, 4) > 0xffff ||
                   read(Item + 4, 4) != Next + I)
                    return false;
            }
            return true;
        }
    };
} // namespace pe_evidence
