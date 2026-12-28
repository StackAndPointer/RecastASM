#include "IncrementalDatalogSession.h"

#include <algorithm>

bool IncrementalDatalogSession::replaceInput(const std::string& RelationName,
                                             const std::vector<std::string>& Rows,
                                             std::string& Error)
{
    if(!Valid)
    {
        Error = "incremental Datalog session is invalid after an earlier failure";
        return false;
    }
    auto* Relation = Program.getRelation(RelationName);
    if(!Relation)
    {
        Error = "incremental input relation not found: " + RelationName;
        Valid = false;
        return false;
    }
    const auto Inputs = Program.getInputRelations();
    if(std::find(Inputs.begin(), Inputs.end(), Relation) == Inputs.end())
    {
        Error = "incremental relation is not an input: " + RelationName;
        Valid = false;
        return false;
    }
    Relation->purge();
    for(const auto& Row : Rows)
    {
        if(!DatalogIO::insertTuple(Row, Program, Relation))
        {
            Error = "could not insert incremental fact into " + RelationName;
            Valid = false;
            return false;
        }
    }
    return true;
}

bool IncrementalDatalogSession::runAll(bool PruneIntermediateRelations, std::string& Error)
{
    if(!Valid)
    {
        Error = "incremental Datalog session is invalid after an earlier failure";
        return false;
    }
    try
    {
        Program.runAll("", "", false, PruneIntermediateRelations);
    }
    catch(const std::exception& E)
    {
        Error = E.what();
        Valid = false;
        return false;
    }
    return true;
}

void IncrementalDatalogSession::clearDerivedRelations(
    const std::vector<std::string>& RelationNames)
{
    if(!Valid)
        return;
    const auto Inputs = Program.getInputRelations();
    for(const auto& Name : RelationNames)
    {
        auto* Relation = Program.getRelation(Name);
        if(Relation && std::find(Inputs.begin(), Inputs.end(), Relation) == Inputs.end())
            Relation->purge();
    }
}

bool IncrementalDatalogSession::execute(const std::vector<std::string>& Strata,
                                        std::string& Error)
{
    if(!Valid)
    {
        Error = "incremental Datalog session is invalid after an earlier failure";
        return false;
    }
    try
    {
        for(const auto& Stratum : Strata)
        {
            std::vector<souffle::RamDomain> Ret;
            Program.executeSubroutine(Stratum, {}, Ret);
        }
    }
    catch(const std::exception& E)
    {
        Error = E.what();
        Valid = false;
        return false;
    }
    return true;
}
