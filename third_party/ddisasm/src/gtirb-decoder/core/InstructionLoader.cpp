//===- InstructionLoader.cpp ------------------------------------*- C++ -*-===//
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
//  GNU Affero General Public License for more details.
//
//  This project is sponsored by the Office of Naval Research, One Liberty
//  Center, 875 N. Randolph Street, Arlington, VA 22203 under contract #
//  N68335-17-C-0700.  The content of the information does not necessarily
//  reflect the position or policy of the Government and no official
//  endorsement should be inferred.
//
//===----------------------------------------------------------------------===//
#include "InstructionLoader.h"
#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <stdexcept>
#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#include <share.h>
#include <sys/stat.h>
#include <random>
#endif

namespace
{
    // IDs in these rows belong to the current Souffle symbol table. Never
    // publish a partial stream or replay it in a different program.
    class FactStream
    {
        std::unique_ptr<FILE, decltype(&std::fclose)> File{nullptr, &std::fclose};
        souffle::Relation* Relation;
        uint64_t Rows = 0;

        void open()
        {
#ifdef _WIN32
            // The exporter runs in a per-run scratch directory. Exclusive
            // creation plus delete-on-close covers concurrent runs and kills.
            std::random_device Random;
            auto Name = "ddisasm-" + std::to_string(Random()) + ".facts.tmp";
            int Fd = -1;
            if(_sopen_s(&Fd, Name.c_str(), _O_CREAT | _O_EXCL | _O_RDWR | _O_BINARY
                            | _O_TEMPORARY | _O_NOINHERIT | _O_SEQUENTIAL,
                        _SH_DENYRW, _S_IREAD | _S_IWRITE) == 0)
            {
                File.reset(_fdopen(Fd, "w+b"));
                if(!File)
                    _close(Fd);
            }
#else
            File.reset(std::tmpfile());
#endif
            if(!File)
                throw std::runtime_error("cannot create DDisasm fact cache");
        }

    public:
        FactStream(souffle::SouffleProgram& Program, const char* Name)
            : Relation(Program.getRelation(Name))
        {
        }

        template <typename T>
        void append(const T& Items)
        {
            if(!Relation || Items.empty())
                return;
            if(!File)
                open();
            std::vector<souffle::RamDomain> Buffer;
            Buffer.reserve(Items.size() * Relation->getArity());
            souffle::tuple Row(Relation);
            for(const auto& Item : Items)
            {
                Row.rewind();
                Row << Item;
                Buffer.insert(Buffer.end(), Row.data, Row.data + Row.size());
            }
            if(std::fwrite(Buffer.data(), sizeof(Buffer[0]), Buffer.size(), File.get())
                   != Buffer.size() || std::fflush(File.get()) != 0)
                throw std::runtime_error("DDisasm fact cache write failed (check disk space)");
            Rows += Items.size();
        }

        uint64_t replay()
        {
            if(!File)
                return 0;
            if(std::fseek(File.get(), 0, SEEK_SET) != 0)
                throw std::runtime_error("cannot rewind DDisasm fact cache");
            const size_t Width = Relation->getArity();
            std::vector<souffle::RamDomain> Buffer(8192 * Width);
            souffle::tuple Row(Relation);
            for(uint64_t Remaining = Rows; Remaining;)
            {
                const size_t Count = std::min<uint64_t>(8192, Remaining);
                if(std::fread(Buffer.data(), Width * sizeof(Buffer[0]), Count, File.get()) != Count)
                    throw std::runtime_error("truncated DDisasm fact cache");
                for(size_t I = 0; I < Count; ++I)
                {
                    std::copy_n(Buffer.data() + I * Width, Width, &Row[0]);
                    Relation->insert(Row);
                }
                Remaining -= Count;
            }
            File.reset();
            return Rows * Width * sizeof(Buffer[0]);
        }
    };
}

void InstructionLoader::operator()(const gtirb::Module& Module, souffle::SouffleProgram& Program)
{
    BinaryFacts Facts;
    const char* Override = std::getenv("DDISASM_SPILL_FACTS");
    uint64_t Size = 0;
    for(const auto& Section : Module.sections())
        if(Section.isFlagSet(gtirb::SectionFlag::Executable))
            for(const auto& Interval : Section.byte_intervals())
                Size += Interval.getInitializedSize();
    const bool X86 = Module.getISA() == gtirb::ISA::IA32 || Module.getISA() == gtirb::ISA::X64;
    if(!X86 || !(Override ? std::string(Override) == "1" : Size >= 1024 * 1024))
    {
        load(Module, Facts);
        insert(Facts, Program);
        return;
    }
    FactStream Instructions(Program, "instruction"), Access(Program, "instruction_op_access"),
        Invalid(Program, "invalid_op_code"), Registers(Program, "register_access");
    size_t Batches = 0, Positions = 0;
    Facts.Spill = [&](const InstructionFacts& Batch) {
        const size_t Count = Batch.positionCount();
        if(!Count)
            return;
        Instructions.append(Batch.instructions());
        Access.append(Batch.opAccess());
        Invalid.append(Batch.invalid());
        Registers.append(Batch.registerAccesses());
        Positions += Count;
        if(++Batches % 32 == 0)
            std::cerr << "\n    fact cache: " << Positions << " positions written" << std::flush;
    };
    load(Module, Facts);
    Facts.flush();
    // Keep operand IDs global across batches, then release the maps before
    // materializing the much larger indexed instruction relations.
    insert(Facts, Program);
    Facts.Operands = OperandFacts{};
    std::cerr << "\n    fact cache: " << Positions << " positions, " << Batches
              << " batches; replaying" << std::flush;
    uint64_t Bytes = 0;
    for(auto* Stream : {&Instructions, &Access, &Invalid, &Registers})
        Bytes += Stream->replay();
    std::cerr << "\n    fact cache: " << Bytes << " bytes replayed and released\n";
}

std::string uppercase(std::string S)
{
    std::transform(S.begin(), S.end(), S.begin(),
                   [](unsigned char C) { return static_cast<unsigned char>(std::toupper(C)); });
    return S;
};

uint8_t rotated_op_index(uint8_t Index, uint8_t OpCount)
{
    if(Index == 1)
    {
        return OpCount;
    }
    else
    {
        return Index - 1;
    }
}

const std::vector<relations::RegBitFieldOp> OperandFacts::reg_bitfields() const
{
    std::vector<relations::RegBitFieldOp> RegBitFieldsForSouffle;
    for(auto It = RegBitFields.begin(); It != RegBitFields.end(); ++It)
    {
        auto Regs = It->first;
        auto Index = It->second;
        uint64_t Cnt = 0;
        for(auto It2 = Regs.begin(); It2 != Regs.end(); ++It2, ++Cnt)
        {
            auto K = relations::RegBitFieldOp{Index, Cnt, *It2};
            RegBitFieldsForSouffle.push_back(K);
        }
    }
    return RegBitFieldsForSouffle;
}

/**
Insert BinaryFacts into the Datalog program.
*/
void InstructionLoader::insert(const BinaryFacts& Facts, souffle::SouffleProgram& Program)
{
    const auto& Instructions = Facts.Instructions;
    const auto& Operands = Facts.Operands;
    relations::insert(Program, "instruction", Instructions.instructions());
    relations::insert(Program, "instruction_writeback", Instructions.writeback());
    relations::insert(Program, "instruction_cond_code", Instructions.conditionCode());
    relations::insert(Program, "instruction_op_access", Instructions.opAccess());
    relations::insert(Program, "invalid_op_code", Instructions.invalid());
    relations::insert(Program, "op_shifted", Instructions.shiftedOps());
    relations::insert(Program, "op_shifted_w_reg", Instructions.shiftedWithRegOps());
    relations::insert(Program, "register_access", Instructions.registerAccesses());
    relations::insert(Program, "op_immediate", Operands.imm());
    relations::insert(Program, "op_regdirect", Operands.reg());
    relations::insert(Program, "op_fp_immediate", Operands.fp_imm());
    relations::insert(Program, "op_indirect", Operands.indirect());
    relations::insert(Program, "op_special", Operands.special());
    relations::insert(Program, "op_register_bitfield", Operands.reg_bitfields());
}

/**
Load register access facts
*/
void InstructionLoader::loadRegisterAccesses(BinaryFacts& Facts, uint64_t Addr,
                                             const cs_insn& CsInstruction)
{
    cs_regs RegsRead, RegsWrite;
    uint8_t RegsReadCount, RegsWriteCount;
    if(cs_regs_access(*CsHandle, &CsInstruction, RegsRead, &RegsReadCount, RegsWrite,
                      &RegsWriteCount)
       != CS_ERR_OK)
    {
        assert(!"cs_regs_access failed");
    }

    gtirb::Addr GtirbAddr = gtirb::Addr(Addr);

    for(uint8_t i = 0; i < RegsReadCount; i++)
    {
        Facts.Instructions.registerAccess(relations::RegisterAccess{
            GtirbAddr, "R", uppercase(cs_reg_name(*CsHandle, RegsRead[i]))});
    }
    for(uint8_t i = 0; i < RegsWriteCount; i++)
    {
        Facts.Instructions.registerAccess(relations::RegisterAccess{
            GtirbAddr, "W", uppercase(cs_reg_name(*CsHandle, RegsWrite[i]))});
    }

    uint64_t OpCount = operandCount(CsInstruction);
    for(uint64_t i = 0; i < OpCount; i++)
    {
        // Translate operand indices to match our operand order shuffling.
        // The datalog treats operands as 1-indexed, and we move the first
        // operand to the end. Thus, we can just substitute zeroes with OpCount.
        uint64_t Index = i == 0 ? OpCount : i;
        uint8_t Access = operandAccess(CsInstruction, i);
        if(Access & CS_AC_READ)
        {
            Facts.Instructions.opAccess(relations::InstructionOpAccess{GtirbAddr, Index, "R"});
        }
        if(Access & CS_AC_WRITE)
        {
            Facts.Instructions.opAccess(relations::InstructionOpAccess{GtirbAddr, Index, "W"});
        }
    }
}
