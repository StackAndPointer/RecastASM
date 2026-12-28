# Keep Souffle's generated aggregate reductions serial with MSVC OpenMP 2.0.
# The generated fallback removes unsupported reduction pragmas but otherwise
# still runs the reduction loop on every worker, racing on the accumulator.
file(READ "${SOURCE}" code)
if(NOT code MATCHES "#pragma omp for reduction")
  return()
endif()

set(marker "__DDISASM_MSVC_AGGREGATES__")
string(REPLACE "PARALLEL_START" "${marker}\nPARALLEL_START" code "${code}")
# Limit replacements to a single generated parallel region.
string(FIND "${code}" "${marker}" next)
string(SUBSTRING "${code}" 0 ${next} patched)
string(LENGTH "${marker}" delimiter_length)
while(NOT next EQUAL -1)
  math(EXPR start "${next} + ${delimiter_length} + 1")
  string(SUBSTRING "${code}" ${start} -1 code)
  string(FIND "${code}" "${marker}" next)
  string(SUBSTRING "${code}" 0 ${next} section)
  string(FIND "${section}" "PARALLEL_END" end)
  if(NOT end EQUAL -1)
    string(SUBSTRING "${section}" 0 ${end} region)
    if(region MATCHES "#pragma omp for reduction")
      string(SUBSTRING "${section}" ${end} -1 rest)
      string(REGEX REPLACE "^PARALLEL_START"
             "#if defined(_OPENMP) && _OPENMP < 200805\n{\n#else\nPARALLEL_START\n#endif"
             region "${region}")
      string(REPLACE "#pragma omp single"
             "#if defined(_OPENMP) && _OPENMP >= 200805\n#pragma omp single\n#endif"
             region "${region}")
      string(REGEX REPLACE "^PARALLEL_END"
             "#if defined(_OPENMP) && _OPENMP < 200805\n}\n#else\nPARALLEL_END\n#endif\n"
             rest "${rest}")
      set(section "${region}${rest}")
    endif()
  endif()
  string(APPEND patched "${section}")
endwhile()
file(WRITE "${SOURCE}" "${patched}")
