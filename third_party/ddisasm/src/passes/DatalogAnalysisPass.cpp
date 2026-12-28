//===- DatalogAnalysisPass.cpp =---------------------------------*- C++ -*-===//
//
//  Copyright (C) 2023 GrammaTech, Inc.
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
#include "DatalogAnalysisPass.h"
#include "IncrementalSchedule.h"

#include <boost/filesystem.hpp>
#include <iomanip>
#include <sstream>
namespace fs = boost::filesystem;

#include <gtirb/gtirb.hpp>
#include <gtirb_pprinter/AuxDataUtils.hpp>

#include "../AuxDataSchema.h"
#include "Interpreter.h"

AnalysisPassResult DatalogAnalysisPass::analyze(const gtirb::Module& Module)
{
    if(!DebugDirRoot.empty())
    {
        DatalogIO::writeFacts(getDebugDir(Module) + "/", *Program);
    }

    if(ExecutionMode == DatalogExecutionMode::SYNTHESIZED)
    {
        DatalogIO::setProfilePath(ProfilePath);
    }

    AnalysisPassResult Result = AnalysisPass::analyze(Module);

    if(!DebugDirRoot.empty())
    {
        DatalogIO::writeRelations(getDebugDir(Module) + "/", *Program);
    }

    if(ExecutionMode == DatalogExecutionMode::SYNTHESIZED)
    {
        std::string Err = DatalogIO::clearProfileDB();
        if(!Err.empty())
        {
            Result.Errors.push_back(Err);
            return Result;
        }
    }

    return Result;
}

void DatalogAnalysisPass::analyzeImpl(AnalysisPassResult& Result, const gtirb::Module& Module)
{
    ReadyForKnownCodeReplacement = false;
    if(ExecutionMode == DatalogExecutionMode::INTERPRETED)
    {
        // Disassemble with the interpreter engine.
        runInterpreter(*Module.getIR(), Module, *Program, InterpreterPath, getDebugDir(Module),
                       LibDir, ProfilePath, ThreadCount);
    }
    else
    {
        // Disassemble with the compiled, synthesized program.
        Program->setNumThreads(ThreadCount);
        const bool pruneImdtRels =
            !RetainDisassemblyRelations && !WriteSouffleOutputs && DebugDirRoot.empty();
        try
        {
            IncrementalDatalogSession Session(*Program);
            std::string Error;
            if(!Session.runAll(pruneImdtRels, Error))
                throw std::runtime_error(Error);
            ReadyForKnownCodeReplacement = RetainDisassemblyRelations;
        }
        catch(std::exception& e)
        {
            Result.Errors.push_back(e.what());
        }
    }
}

void addRelationsToMap(souffle::SouffleProgram& Program,
                       const std::vector<souffle::Relation*>& Relations,
                       std::map<std::string, std::tuple<std::string, std::string>>& Map,
                       const std::string& Namespace)
{
    for(souffle::Relation* Relation : Relations)
    {
        if(Relation->getArity() == 0)
        {
            continue;
        }

        std::stringstream Type;
        DatalogIO::serializeType(Type, Relation);

        // Write CSV to buffer.
        std::stringstream Csv;
        DatalogIO::writeRelation(Csv, Program, Relation);

        // TODO: Compress CSV.
        Map[Namespace + "." + Relation->getName()] = {Type.str(), Csv.str()};
    }
}

void writeRelationAuxdata(souffle::SouffleProgram& Program, gtirb::Module& Module,
                          const std::string& Namespace)
{
    auto Facts = aux_data::util::getOrDefault<gtirb::schema::SouffleFacts>(Module);
    auto Outputs = aux_data::util::getOrDefault<gtirb::schema::SouffleOutputs>(Module);

    addRelationsToMap(Program, Program.getInputRelations(), Facts, Namespace);
    addRelationsToMap(Program, Program.getInternalRelations(), Outputs, Namespace);
    addRelationsToMap(Program, Program.getOutputRelations(), Outputs, Namespace);

    Module.addAuxData<gtirb::schema::SouffleFacts>(std::move(Facts));
    Module.addAuxData<gtirb::schema::SouffleOutputs>(std::move(Outputs));
}

void DatalogAnalysisPass::transformImpl(AnalysisPassResult& Result, gtirb::Context& Context,
                                        gtirb::Module& Module)
{
    if(WriteSouffleOutputs)
    {
        writeRelationAuxdata(*Program, Module, getNameSlug());
    }
}

void DatalogAnalysisPass::clear()
{
    ReadyForKnownCodeReplacement = false;
    Program.reset();
}

bool DatalogAnalysisPass::replaceKnownCode(const std::vector<uint64_t>& Addresses, bool Is64Bit,
                                          const RestoreHints& Restore, std::string& Error)
{
    if(!Program || !ReadyForKnownCodeReplacement)
    {
        Error = "incremental Datalog session is not initialized";
        return false;
    }
    IncrementalDatalogSession Session(*Program);
    // Failed updates may leave the program partially invalidated.
    ReadyForKnownCodeReplacement = false;
    std::vector<std::string> Rows;
    Rows.reserve(Addresses.size());
    for(const auto Address : Addresses)
    {
        std::ostringstream Row;
        Row << "0x" << std::hex << Address;
        Rows.push_back(Row.str());
    }
    if(!Session.replaceInput("known_code", Rows, Error))
        return false;
    const auto& Strata = disassemblyIncrementalSchedule(Is64Bit);
    auto Invalidated = Strata;
    static const std::vector<std::string> DependentRelations = {
        "base_relative_operand", "base_relative_operation", "block_implies_block",
        "block_next", "cmp_defines", "code_in_block_candidate", "compare_and_jump_immediate",
        "compare_and_jump_indirect", "compare_and_jump_indirect_op_valid",
        "compare_and_jump_register", "const_value_reg_used", "data_block_candidate",
        "def_used_for_address", "flags_and_jump_pair", "got_relative_operand",
        "jump_table_element_access", "jump_table_max", "jump_table_signed", "jump_table_start",
        "jump_table_target", "last_value_reg_limit", "no_return_call_propagated",
        "no_value_reg_limit", "possible_target", "possible_target_from", "reg_def_use.def_used",
        "reg_def_use.live_var_at_block_end", "reg_def_use.live_var_at_prior_used",
        "reg_def_use.live_var_used", "reg_def_use.return_val_used", "reg_has_base_image",
        "reg_has_got", "reg_reg_arithmetic_operation_defs", "relative_jump_table_entry_candidate",
        "segment_target_range", "self_contained_segment", "stack_def_use.def_used",
        "stack_def_use.live_var_at_block_end", "stack_def_use.live_var_at_prior_used",
        "stack_def_use.live_var_used", "stack_def_use.live_var_used_in_block", "tls_desc_call",
        "tls_get_addr", "value_reg", "value_reg_edge", "value_reg_limit", "value_reg_unsupported"};
    Invalidated.insert(Invalidated.end(), DependentRelations.begin(), DependentRelations.end());
    Session.clearDerivedRelations(Invalidated);
    Restore(*Program);
    ReadyForKnownCodeReplacement = Session.execute(Strata, Error);
    return ReadyForKnownCodeReplacement;
}
