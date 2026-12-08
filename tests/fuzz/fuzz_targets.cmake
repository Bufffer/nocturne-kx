# Fuzz harnesses in tests/fuzz/. Each fuzz_<harness>.cpp defines
# LLVMFuzzerTestOneInput and nocturne::fuzz::seeds() and is built two ways:
#
#   BUILD_FUZZER=ON, Clang   fuzz-<name>         libFuzzer + ASan + UBSan, run by
#                                                the fuzzing job in cmake.yml
#   BUILD_TESTS=ON           fuzz-<name>-driver  linked with fuzz_driver.cpp, which
#                                                runs seeds plus deterministic
#                                                random and mutated inputs; a CTest
#                                                test (label "fuzz") on every
#                                                compiler and OS
#
# Included from the top-level CMakeLists.txt: source paths are relative to the
# project root, and the binaries land next to the other test executables.

set(_nkx_fuzz_dir ${CMAKE_CURRENT_LIST_DIR})

set(_nkx_fuzz_with_libfuzzer OFF)
if(BUILD_FUZZER)
    if(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        set(_nkx_fuzz_with_libfuzzer ON)
    else()
        message(STATUS "tests/fuzz harnesses need Clang's libFuzzer; skipped for ${CMAKE_CXX_COMPILER_ID}")
    endif()
endif()

function(_nkx_fuzz_link target with_pqc)
    target_include_directories(${target} PRIVATE ${SODIUM_INCLUDE_DIRS} ${PROJECT_SOURCE_DIR}/src)
    target_compile_options(${target} PRIVATE ${SODIUM_CFLAGS_OTHER})
    target_link_libraries(${target} PRIVATE ${SODIUM_LIBRARIES})
    if(with_pqc AND ENABLE_PQC)
        target_include_directories(${target} PRIVATE ${LIBOQS_INCLUDE_DIR})
        target_link_libraries(${target} PRIVATE ${LIBOQS_LIBRARY})
        if(WIN32)
            target_link_libraries(${target} PRIVATE bcrypt)
        endif()
    endif()
endfunction()

# _nkx_add_fuzz_harness(<harness> [PQC] [DRIVER_RUNS <n>] [SOURCES <library sources...>])
#   PQC          the harness reaches the KEM backends: link liboqs when ENABLE_PQC
#   DRIVER_RUNS  random and mutated inputs for the CTest driver (default 300)
#   SOURCES      library sources the harness exercises
function(_nkx_add_fuzz_harness harness)
    cmake_parse_arguments(PARSE_ARGV 1 arg "PQC" "DRIVER_RUNS" "SOURCES")
    string(REPLACE "_" "-" name ${harness})
    set(sources ${_nkx_fuzz_dir}/fuzz_${harness}.cpp ${arg_SOURCES})
    if(NOT arg_DRIVER_RUNS)
        set(arg_DRIVER_RUNS 300)
    endif()

    if(_nkx_fuzz_with_libfuzzer)
        add_executable(fuzz-${name} ${sources})
        _nkx_fuzz_link(fuzz-${name} ${arg_PQC})
        # -fno-sanitize-recover: a UBSan report must end the run, otherwise
        # libFuzzer never sees it as a crash.
        set(flags -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all)
        target_compile_options(fuzz-${name} PRIVATE ${flags} -fno-omit-frame-pointer)
        target_link_options(fuzz-${name} PRIVATE ${flags})
    endif()

    if(BUILD_TESTS)
        add_executable(fuzz-${name}-driver ${sources} ${_nkx_fuzz_dir}/fuzz_driver.cpp)
        _nkx_fuzz_link(fuzz-${name}-driver ${arg_PQC})
        add_test(NAME fuzz-${name}-driver COMMAND fuzz-${name}-driver -runs=${arg_DRIVER_RUNS})
        set_tests_properties(fuzz-${name}-driver PROPERTIES LABELS fuzz)
    endif()
endfunction()

# transport.hpp and handshake.hpp are header-only.
_nkx_add_fuzz_harness(frame)
_nkx_add_fuzz_harness(handshake)
# Every ReplayDB input writes and renames the store several times: slow on
# Windows file systems, so the driver runs fewer inputs.
_nkx_add_fuzz_harness(replay_db DRIVER_RUNS 100 SOURCES
    src/core/file_io.cpp
    src/core/side_channel.cpp
    src/security/inline/audit_logger.cpp
    src/security/inline/replay_db.cpp
)
_nkx_add_fuzz_harness(decrypt PQC SOURCES
    src/core/file_io.cpp
    src/core/side_channel.cpp
    src/protocol/packet.cpp
    src/protocol/messaging.cpp
    src/security/inline/audit_logger.cpp
    src/security/inline/memory_protection.cpp
    src/security/inline/replay_db.cpp
    src/pqc/kem/kem_interface.cpp
    src/pqc/kem/kem_factory.cpp
    src/pqc/sig/sig_interface.cpp
    src/pqc/sig/sig_factory.cpp
)
