# SPDX-FileCopyrightText: 2026 StackAndPointer
# SPDX-License-Identifier: AGPL-3.0-or-later

# GrammaTech distributes a complete x64 SDK without CMake package metadata.
if(NOT WIN32 OR NOT CMAKE_SIZEOF_VOID_P EQUAL 8)
  message(FATAL_ERROR "DDISASM_WINDOWS_SDK requires a 64-bit Windows host build")
endif()

# Ninja consumes UTF-8 diagnostics. CMake can decode the compiler probe with
# the system ANSI code page instead, leaving /showIncludes unrecognized.
if(MSVC AND CMAKE_GENERATOR MATCHES "Ninja" AND CMAKE_CL_SHOWINCLUDES_PREFIX MATCHES "^娉ㄦ剰:")
  set(CMAKE_CL_SHOWINCLUDES_PREFIX "注意: 包含文件:  ")
endif()

function(sdk_header_version output header)
  set(parts)
  foreach(macro IN LISTS ARGN)
    file(STRINGS "${DDISASM_WINDOWS_SDK}/include/${header}" definition
         REGEX "^#define[ \t]+${macro}[ \t]+[0-9]+")
    if(NOT definition MATCHES "[ \t]([0-9]+)")
      message(FATAL_ERROR "Missing ${macro} in ${header}")
    endif()
    list(APPEND parts "${CMAKE_MATCH_1}")
  endforeach()
  list(JOIN parts "." version)
  set(${output} "${version}" PARENT_SCOPE)
endfunction()

function(import_sdk_library name minimum)
  string(TOUPPER "${name}" prefix)
  sdk_header_version(version "${name}/version.h" ${prefix}_MAJOR_VERSION
                     ${prefix}_MINOR_VERSION ${prefix}_PATCH_VERSION)
  if(version VERSION_LESS minimum)
    message(FATAL_ERROR "${name} ${version} is older than ${minimum}")
  endif()
  message(STATUS "Windows SDK: ${name} ${version}")
  add_library(${name} SHARED IMPORTED)
  set_target_properties(${name} PROPERTIES
    IMPORTED_IMPLIB "${DDISASM_WINDOWS_SDK}/lib/${name}.lib"
    IMPORTED_LOCATION "${DDISASM_WINDOWS_SDK}/bin/${name}.dll"
    INTERFACE_INCLUDE_DIRECTORIES "${DDISASM_WINDOWS_SDK}/include")
endfunction()

import_sdk_library(gtirb 2.2.0)
import_sdk_library(gtirb_pprinter 2.2.6)
find_path(GTIRB_PROTOBUF_INCLUDE_DIR google/protobuf/port_def.inc REQUIRED)
target_include_directories(gtirb INTERFACE "${GTIRB_PROTOBUF_INCLUDE_DIR}")
set(GTIRB_USE_SYSTEM_BOOST ON)
