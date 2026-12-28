//===- DisassemblyPass.cpp =-------------------------------------*- C++ -*-===//
//
//  Copyright (C) 2023 GrammaTech, Inc.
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
#include "DisassemblyPass.h"

#include "../gtirb-decoder/CompositeLoader.h"
#include "../gtirb-decoder/Relations.h"
#include "../gtirb-decoder/core/ModuleLoader.h"
#include "Disassembler.h"
#include <fstream>

std::map<DisassemblyPass::Target, DisassemblyPass::Factory>& DisassemblyPass::loaders()
{
    static std::map<Target, Factory> Loaders;
    return Loaders;
}

void DisassemblyPass::loadImpl(AnalysisPassResult& Result, const gtirb::Context& Context,
                               const gtirb::Module& Module, AnalysisPass* PreviousPass)
{
    auto Target = std::make_tuple(Module.getFileFormat(), Module.getISA(), Module.getByteOrder());
    auto Factories = loaders();
    if(auto It = Factories.find(Target); It != Factories.end())
    {
        auto Loader = (It->second)();
        Program = Loader.load(Module);
    }
    else
    {
        std::stringstream StrBuilder;
        StrBuilder << Module.getName() << ": "
                   << "Unsupported binary target: " << binaryFormat(Module.getFileFormat()) << "-"
                   << binaryISA(Module.getISA()) << "-" << binaryEndianness(Module.getByteOrder())
                   << "\n\nAvailable targets:\n";

        for(auto [Target, Loader] : Factories)
        {
            auto [FileFormat, Arch, ByteOrder] = Target;
            StrBuilder << "\t" << binaryFormat(FileFormat) << "-" << binaryISA(Arch) << "-"
                       << binaryEndianness(ByteOrder) << "\n";
        }
        Result.Errors.push_back(StrBuilder.str());
    }

    if(NoCfiDirectives)
    {
        std::vector<std::string> Options;
        Options.push_back("no-cfi-directives");
        relations::insert(*Program, "option", Options);
    }
}

void DisassemblyPass::transformImpl(AnalysisPassResult& Result, gtirb::Context& Context,
                                    gtirb::Module& Module)
{
    DatalogAnalysisPass::transformImpl(Result, Context, Module);

    disassembleModule(Context, Module, *Program, SelfDiagnose);
    performSanityChecks(Result, *Program, SelfDiagnose, IgnoreErrors);
    if(MsvcStructures.empty())
        return;
    auto* Fields = Program->getRelation("pe_msvc_structure");
    if(!Fields)
    {
        Result.Errors.push_back("Missing pe_msvc_structure output relation");
        return;
    }
    // Souffle iteration order is not part of the external file format.
    std::map<uint64_t, std::string> Rows;
    for(auto& Field : *Fields)
    {
        uint64_t Owner, Site, Value, Width;
        std::string Role, Reason, RuleId, RuleConditions;
        uint64_t RuleVersion = 0;
        Field >> Owner >> Site >> Value >> Width >> Role >> Reason >> RuleId >> RuleVersion >> RuleConditions;
        if(RuleId.empty() || RuleVersion == 0 || RuleConditions.empty())
        {
            Result.Errors.push_back("Invalid pe_msvc_structure provenance tuple");
            return;
        }
        std::ostringstream Row;
        Row << "field\t0x" << std::hex << Owner << "\t0x" << Site << "\t0x" << Value << std::dec
            << '\t' << Width << '\t' << Role << '\t' << Reason << '\t' << RuleId << '\t'
            << RuleVersion << '\t' << RuleConditions << '\n';
        if(!Rows.emplace(Site, Row.str()).second)
        {
            Result.Errors.push_back("Ambiguous MSVC field at " + std::to_string(Site));
            return;
        }
    }
    std::ofstream Out(MsvcStructures, std::ios::binary);
    Out << "msvc-structures-v2\towner\tsite\tvalue\twidth\tclass\treason\trule_id\trule_version\trule_conditions\n";
    for(const auto& Row : Rows)
        Out << Row.second;
    Out.close();
    if(!Out)
        Result.Errors.push_back("Could not write " + MsvcStructures);
}
