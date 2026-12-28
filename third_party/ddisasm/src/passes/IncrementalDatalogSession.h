//===- IncrementalDatalogSession.h ------------------------------*- C++ -*-===//
#ifndef DDISASM_INCREMENTAL_DATALOG_SESSION_H_
#define DDISASM_INCREMENTAL_DATALOG_SESSION_H_

#include <string>
#include <vector>

#include "../gtirb-decoder/DatalogIO.h"

// A persistent synthesized Souffle program session. The caller owns the
// dependency ordered stratum list; this keeps the session independent of a
// particular generated architecture program.
class IncrementalDatalogSession
{
public:
    explicit IncrementalDatalogSession(souffle::SouffleProgram& Program)
        : Program(Program)
    {
    }

    bool replaceInput(const std::string& RelationName, const std::vector<std::string>& Rows,
                      std::string& Error);
    bool runAll(bool PruneIntermediateRelations, std::string& Error);
    void clearDerivedRelations(const std::vector<std::string>& RelationNames);
    bool execute(const std::vector<std::string>& Strata, std::string& Error);

private:
    souffle::SouffleProgram& Program;
    bool Valid = true;
};

#endif
