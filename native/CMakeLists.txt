cmake_minimum_required(VERSION 3.20)
project(sextant_native C CXX)

# Sextant's native part: Ghidra's decompiler (third_party/ghidra, Apache-2.0) as a server (sextant-decomp), and the
# sleigh specifications of every processor of Ghidra, compiled by Ghidra's sleigh compiler into
# <build>/specs/<processor>/ (with their .ldefs, .pspec and .cspec).
#
#   cmake -S native -B build -G Ninja -DCMAKE_BUILD_TYPE=Release && cmake --build build

set(GHIDRA "${CMAKE_CURRENT_SOURCE_DIR}/../third_party/ghidra")
set(CPP "${GHIDRA}/decompile/cpp")

# The groups of Ghidra's Makefile (decompile/cpp/Makefile)
set(CORE xml marshal space float address pcoderaw translate opcodes metatype globalcontext)
set(DECCORE capability architecture options graph cover block cast typeop database cpool
    comment stringmanage modelrules fspec action loadimage grammar varnode op type
    variable varmap jumptable emulate emulateutil flow userop expression multiprecision
    funcdata funcdata_block funcdata_op funcdata_varnode unionresolve pcodeinject
    heritage prefersplit rangeutil ruleaction subflow blockaction merge double
    transform constseq bitfield coreaction condexe override dynamic crc32 prettyprint
    printlanguage printc printjava memstate opbehavior paramid signature)
set(SLEIGH sleigh pcodeparse pcodecompile sleighbase slghsymbol
    slghpatexpress slghpattern semantics context slaformat compression filemanage)
set(SLACOMP slgh_compile slghparse slghscan)
set(LIBEXTRA sleigh_arch inject_sleigh libdecomp)
file(GLOB ZLIB_SOURCES "${GHIDRA}/decompile/zlib/*.c")

function(ghidra_sources out)
    set(result)
    foreach(name ${ARGN})
        list(APPEND result "${CPP}/${name}.cc")
    endforeach()
    set(${out} ${result} PARENT_SCOPE)
endfunction()

ghidra_sources(LIB_SOURCES ${CORE} ${DECCORE} ${SLEIGH} ${LIBEXTRA})
ghidra_sources(SLA_SOURCES ${CORE} ${SLEIGH} ${SLACOMP})

if(MSVC)
    set(GHIDRA_DEFINITIONS LOCAL_ZLIB NO_GZIP WINDOWS _WINDOWS _SECURE_SCL=0 _HAS_ITERATOR_DEBUGGING=0
        _CRT_SECURE_NO_DEPRECATE _CRT_NONSTDC_NO_DEPRECATE _CRT_SECURE_NO_WARNINGS)
    if(CMAKE_SIZEOF_VOID_P EQUAL 8)
        list(APPEND GHIDRA_DEFINITIONS WIN64 _WIN64)
    endif()
    set(GHIDRA_OPTIONS /EHsc /bigobj /W0 /utf-8)
else()
    set(GHIDRA_DEFINITIONS LOCAL_ZLIB NO_GZIP)
    set(GHIDRA_OPTIONS -w)
endif()

add_library(ghidra_zlib STATIC ${ZLIB_SOURCES})
target_compile_definitions(ghidra_zlib PRIVATE ${GHIDRA_DEFINITIONS})

# OBJECT: every object is linked (the print languages and architectures register through static objects)
add_library(ghidra_decomp OBJECT ${LIB_SOURCES})
target_compile_features(ghidra_decomp PUBLIC cxx_std_17)
target_include_directories(ghidra_decomp PUBLIC "${CPP}")
target_compile_definitions(ghidra_decomp PUBLIC ${GHIDRA_DEFINITIONS})
target_compile_options(ghidra_decomp PRIVATE ${GHIDRA_OPTIONS})
target_link_libraries(ghidra_decomp PUBLIC ghidra_zlib)

add_executable(sleigh ${SLA_SOURCES})
target_compile_features(sleigh PRIVATE cxx_std_17)
target_include_directories(sleigh PRIVATE "${CPP}")
target_compile_definitions(sleigh PRIVATE ${GHIDRA_DEFINITIONS})
target_compile_options(sleigh PRIVATE ${GHIDRA_OPTIONS})
target_link_libraries(sleigh PRIVATE ghidra_zlib)

add_executable(sextant-decomp decomp_server.cpp)
target_link_libraries(sextant-decomp PRIVATE ghidra_decomp)
if(MSVC)
    target_compile_options(sextant-decomp PRIVATE /EHsc /W3 /utf-8)
    target_compile_definitions(sextant-decomp PRIVATE NOMINMAX)
endif()

# The specifications: each processor's languages folder into specs/<processor>, its .slaspec compiled
set(SPECS "${CMAKE_CURRENT_BINARY_DIR}/specs")
set(SPEC_FILES)
file(GLOB PROCESSORS LIST_DIRECTORIES true "${GHIDRA}/Processors/*")
foreach(dir ${PROCESSORS})
    get_filename_component(processor "${dir}" NAME)
    set(languages "${dir}/data/languages")
    if(NOT IS_DIRECTORY "${languages}")
        continue()
    endif()
    file(GLOB_RECURSE copied RELATIVE "${languages}" "${languages}/*.ldefs" "${languages}/*.pspec"
         "${languages}/*.cspec" "${languages}/*.opinion" "${languages}/*.xml")
    foreach(name ${copied})
        add_custom_command(OUTPUT "${SPECS}/${processor}/${name}"
            COMMAND ${CMAKE_COMMAND} -E copy_if_different "${languages}/${name}" "${SPECS}/${processor}/${name}"
            DEPENDS "${languages}/${name}")
        list(APPEND SPEC_FILES "${SPECS}/${processor}/${name}")
    endforeach()
    file(GLOB_RECURSE includes "${languages}/*.sinc")
    file(GLOB slaspecs "${languages}/*.slaspec")
    foreach(spec ${slaspecs})
        # (riscv.lp64d.slaspec: only the extension removed, NAME_WE would stop at the first dot)
        get_filename_component(name "${spec}" NAME)
        string(REGEX REPLACE "\\.slaspec$" "" name "${name}")
        add_custom_command(OUTPUT "${SPECS}/${processor}/${name}.sla"
            COMMAND ${CMAKE_COMMAND} -E make_directory "${SPECS}/${processor}"
            COMMAND $<TARGET_FILE:sleigh> "${spec}" "${SPECS}/${processor}/${name}.sla"
            WORKING_DIRECTORY "${languages}"
            DEPENDS sleigh "${spec}" ${includes}
            COMMENT "sleigh ${processor}/${name}.slaspec")
        list(APPEND SPEC_FILES "${SPECS}/${processor}/${name}.sla")
    endforeach()
endforeach()
add_custom_target(sleigh_specs ALL DEPENDS ${SPEC_FILES})
add_dependencies(sextant-decomp sleigh_specs)
