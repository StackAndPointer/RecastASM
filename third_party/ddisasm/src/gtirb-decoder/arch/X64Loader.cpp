//===- X64Loader.cpp -------------------------------------------*- C++ -*-===//
//
//  Copyright (C) 2020 GrammaTech, Inc.
//  RecastASM modifications (2026-12-21): Copyright (c) 2026 StackAndPointer
//
//  This code is licensed under the GNU Affero General Public License
//  as published by the Free Software Foundation, either version 3 of
//  the License, or (at your option) any later version. See the
//  LICENSE.txt file in the project root for license terms or visit
//  https://www.gnu.org/licenses/agpl.txt.
//
//  This program is distributed in the hope that it will be useful,
//  but WITHOUT ANY WARRANTY; without even the implied warranty of
//  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
//  GNU Affero General Public
//  License for more details.
//
//  This project is sponsored by the Office of Naval Research, One Liberty
//  Center, 875 N. Randolph Street, Arlington, VA 22203 under contract #
//  N68335-17-C-0700.  The content of the information does not necessarily
//  reflect the position or policy of the Government and no official
//  endorsement should be inferred.
//
//===----------------------------------------------------------------------===//
#include "X64Loader.h"

#include <string>

void X64Loader::decode(BinaryFacts& Facts, const uint8_t* Bytes, uint64_t Size, uint64_t Addr)
{
    // Advance only local copies; the loader still tries every byte offset.
    size_t Remaining = static_cast<size_t>(Size);
    uint64_t NextAddr = Addr;
    const bool Decoded =
        cs_disasm_iter(*CsHandle, &Bytes, &Remaining, &NextAddr, DecodeBuffer.get());

    // Build datalog instruction facts from Capstone instruction.
    std::optional<relations::Instruction> Instruction;
    if(Decoded)
    {
        Instruction = build(Facts, *DecodeBuffer);
    }

    if(Instruction)
    {
        // Add the instruction to the facts table.
        Facts.Instructions.add(std::move(*Instruction));
        loadRegisterAccesses(Facts, Addr, *DecodeBuffer);
    }
    else
    {
        // Add address to list of invalid instruction locations.
        Facts.Instructions.invalid(gtirb::Addr(Addr));
    }

    Facts.flushIfFull();
}

std::optional<relations::Instruction> X64Loader::build(BinaryFacts& Facts,
                                                       const cs_insn& CsInstruction)
{
    cs_x86& Details = CsInstruction.detail->x86;
    auto [Prefix, Name] = splitMnemonic(CsInstruction);
    relations::Instruction::OperandSlots OpCodes{};

    if(Name != "NOP")
    {
        const size_t OpCount = Details.op_count;
        for(size_t i = 0; i < OpCount; i++)
        {
            // Load capstone operand.
            cs_x86_op& CsOp = Details.operands[i];

            // Build operand for datalog fact.
            std::optional<relations::Operand> Op = build(CsOp);
            if(!Op)
            {
                return std::nullopt;
            }

            // Intern every operand in the original order, even beyond the four
            // Datalog slots. Move operand zero to the end of the rotated list.
            uint64_t OpIndex = Facts.Operands.add(*Op);
            const size_t Slot = i == 0 ? OpCount - 1 : i - 1;
            if(Slot < OpCodes.size())
                OpCodes[Slot] = OpIndex;
        }
    }

    gtirb::Addr Addr(CsInstruction.address);
    uint64_t Size(CsInstruction.size);
    uint8_t Imm(Details.encoding.imm_offset), Disp(Details.encoding.disp_offset);
    return relations::Instruction{Addr, Size, std::move(Prefix), std::move(Name), OpCodes, Imm, Disp};
}

std::tuple<std::string, std::string> X64Loader::splitMnemonic(const cs_insn& CsInstruction)
{
    std::string PrefixName = uppercase(CsInstruction.mnemonic);
    std::string Prefix, Name;
    size_t Pos = PrefixName.find(' ');
    if(Pos != std::string::npos)
    {
        Prefix = PrefixName.substr(0, Pos);
        Name = PrefixName.substr(Pos + 1);
    }
    else
    {
        Prefix = "";
        Name = PrefixName;
    }
    return {Prefix, Name};
}

std::optional<relations::Operand> X64Loader::build(const cs_x86_op& CsOp)
{
    auto registerName = [this](unsigned int Reg) {
        return (Reg == X86_REG_INVALID) ? "NONE" : uppercase(cs_reg_name(*CsHandle, Reg));
    };

    switch(CsOp.type)
    {
        case X86_OP_REG:
            return registerName(CsOp.reg);
        case X86_OP_IMM:
        {
            relations::ImmOp I = {CsOp.imm, CsOp.size};
            return I;
        }
        case X86_OP_MEM:
        {
            relations::IndirectOp I = {registerName(CsOp.mem.segment),
                                       registerName(CsOp.mem.base),
                                       registerName(CsOp.mem.index),
                                       CsOp.mem.scale,
                                       CsOp.mem.disp,
                                       CsOp.size};
            return I;
        }
        case X86_OP_INVALID:
        default:
            break;
    }
    return std::nullopt;
}

uint8_t X64Loader::operandCount(const cs_insn& CsInstruction)
{
    const cs_x86& Details = CsInstruction.detail->x86;
    return Details.op_count;
}

uint8_t X64Loader::operandAccess(const cs_insn& CsInstruction, uint64_t Index)
{
    const cs_x86& Details = CsInstruction.detail->x86;
    const cs_x86_op& op = Details.operands[Index];
    return op.access;
}
