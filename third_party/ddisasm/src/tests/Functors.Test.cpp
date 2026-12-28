#include <gtest/gtest.h>

#include <fstream>
#include <gtirb/gtirb.hpp>

#include "../Functors.h"

TEST(Thumb32BranchOffsetTest, read_branch_offset)
{
    // 00000030 <main>:
    //  30:   b580            push    {r7, lr}
    //  32:   af00            add     r7, sp, #0
    //  34:   2114            movs    r1, #20
    //  36:   200a            movs    r0, #10
    //  38:   f7ff fffe       bl      0 <fun>
    //        ____ ____
    //         │    └── lower instruction
    //         └── upper instruction
    //
    EXPECT_EQ(functor_thumb32_branch_offset(0xfffef7ff), -4);
}

TEST(FunctorDataTest, initialized_ranges)
{
    gtirb::Context Ctx;
    auto* Module = gtirb::Module::Create(Ctx, "indexed");
    Module->setByteOrder(gtirb::ByteOrder::Little);
    auto* Text = Module->addSection(Ctx, ".text");
    Text->addFlags(gtirb::SectionFlag::Loaded, gtirb::SectionFlag::Executable);
    const std::vector<uint8_t> Bytes{0x12, 0x34};
    auto* First = Text->addByteInterval(Ctx, gtirb::Addr(0x1000), Bytes.begin(), Bytes.end(), 8);
    auto* Second = Text->addByteInterval(Ctx, gtirb::Addr(0x1008), Bytes.begin(), Bytes.end(), 2);
    auto* Unloaded = Module->addSection(Ctx, ".unloaded");
    Unloaded->addFlag(gtirb::SectionFlag::Initialized);
    Unloaded->addByteInterval(Ctx, gtirb::Addr(0x2000), Bytes.begin(), Bytes.end(), 2);

    FunctorContextManager Manager;
    Manager.useModule(Module);
    EXPECT_EQ(Manager.getByteInterval(0x1000, 2), First);
    EXPECT_EQ(Manager.getByteInterval(0x1001, 1), First);
    EXPECT_EQ(Manager.getByteInterval(0x1001, 2), nullptr);
    EXPECT_EQ(Manager.getByteInterval(0x1002, 1), nullptr);
    EXPECT_EQ(Manager.getByteInterval(0x1008, 2), Second);
    EXPECT_EQ(Manager.getByteInterval(0x2000, 1), nullptr);
    uint8_t Result[2]{};
    Manager.readData(0x1000, Result, 2);
    EXPECT_EQ(Result[0], 0x12);
    EXPECT_EQ(Result[1], 0x34);

    auto* Empty = gtirb::Module::Create(Ctx, "empty");
    Empty->setByteOrder(gtirb::ByteOrder::Big);
    Manager.useModule(Empty);
    EXPECT_EQ(Manager.getByteInterval(0x1000, 1), nullptr);
    EXPECT_TRUE(Manager.IsBigEndian);
}

TEST(FunctorDataTest, overlapping_ranges_preserve_gtirb_order)
{
    gtirb::Context Ctx;
    auto* Module = gtirb::Module::Create(Ctx, "overlapping");
    Module->setByteOrder(gtirb::ByteOrder::Little);
    auto* Text = Module->addSection(Ctx, ".text");
    Text->addFlags(gtirb::SectionFlag::Loaded, gtirb::SectionFlag::Executable);
    const std::vector<uint8_t> Bytes{1, 2, 3, 4};
    auto* First = Text->addByteInterval(Ctx, gtirb::Addr(0x1000), Bytes.begin(), Bytes.end(), 4);
    auto* Second = Text->addByteInterval(Ctx, gtirb::Addr(0x1002), Bytes.begin(), Bytes.end(), 4);

    FunctorContextManager Manager;
    Manager.useModule(Module);
    const auto& Matching = Text->findByteIntervalsOn(gtirb::Addr(0x1002));
    ASSERT_FALSE(Matching.empty());
    EXPECT_EQ(Manager.getByteInterval(0x1002, 2), &*Matching.begin());
    EXPECT_EQ(Manager.getByteInterval(0x1000, 2), First);
    EXPECT_EQ(Manager.getByteInterval(0x1002, 4), Second);
}

TEST(FunctorDataTest, partially_addressed_section_uses_gtirb_lookup)
{
    gtirb::Context Ctx;
    auto* Module = gtirb::Module::Create(Ctx, "unplaced");
    Module->setByteOrder(gtirb::ByteOrder::Little);
    auto* Text = Module->addSection(Ctx, ".text");
    Text->addFlags(gtirb::SectionFlag::Loaded, gtirb::SectionFlag::Executable);
    const std::vector<uint8_t> Bytes{0x12, 0x34};
    Text->addByteInterval(Ctx, gtirb::Addr(0x1000), Bytes.begin(), Bytes.end());
    Text->addByteInterval(Ctx, Bytes.begin(), Bytes.end());
    ASSERT_FALSE(Text->getAddress());

    FunctorContextManager Manager;
    Manager.useModule(Module);
    EXPECT_EQ(Manager.getByteInterval(0x1000, 1), nullptr);
}
