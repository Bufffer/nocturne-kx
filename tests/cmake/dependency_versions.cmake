# Regression test for NKX-AUD-028: the configure step refuses a liboqs or
# libsodium older than the supported minimum, refuses a liboqs whose version
# it cannot read, and warns about a liboqs older than the pinned release.
# Every case configures the real project against a fake install that holds
# only the files the configure step reads; nothing is compiled.
#
# ctest runs it as: cmake -DNKX_PARAMS=<build>/dependency-version-test/params.cmake -P <this file>
cmake_minimum_required(VERSION 3.20)

if(NOT DEFINED NKX_PARAMS OR NOT EXISTS "${NKX_PARAMS}")
    message(FATAL_ERROR "pass -DNKX_PARAMS=<params.cmake>; CMakeLists.txt writes it when BUILD_TESTS=ON")
endif()
include("${NKX_PARAMS}")

file(REMOVE_RECURSE "${NKX_WORK_DIR}")
file(MAKE_DIRECTORY "${NKX_WORK_DIR}")

# Toolchain of the enclosing build, as an initial cache so that list values
# (CMAKE_PREFIX_PATH) need no quoting.
set(_init_cache "${NKX_WORK_DIR}/init-cache.cmake")
file(WRITE "${_init_cache}" "")
foreach(_entry C_COMPILER CXX_COMPILER MAKE_PROGRAM TOOLCHAIN_FILE PREFIX_PATH)
    if(NOT "${NKX_${_entry}}" STREQUAL "")
        file(APPEND "${_init_cache}"
             "set(CMAKE_${_entry} [==[${NKX_${_entry}}]==] CACHE STRING \"\")\n")
    endif()
endforeach()

# Fake liboqs install: include/oqs/{oqs.h,oqsconfig.h} and lib/liboqs.a.
# <config> is the body of oqsconfig.h. Sets <out_prefix>_LIB and _INC.
function(nkx_fake_liboqs out_prefix name config)
    set(_root "${NKX_WORK_DIR}/${name}")
    file(WRITE "${_root}/include/oqs/oqs.h" "/* fake */\n")
    file(WRITE "${_root}/include/oqs/oqsconfig.h" "${config}\n")
    file(WRITE "${_root}/lib/liboqs.a" "")
    set(${out_prefix}_LIB "${_root}/lib/liboqs.a" PARENT_SCOPE)
    set(${out_prefix}_INC "${_root}/include" PARENT_SCOPE)
endfunction()

# Fake libsodium <version>: headers + library on Windows (found with
# find_path/find_library), a pkg-config file elsewhere. Sets <out_var> to the
# extra configure arguments (or environment) that select it.
function(nkx_fake_libsodium out_args out_env version)
    set(_root "${NKX_WORK_DIR}/libsodium-${version}")
    if(CMAKE_HOST_WIN32)
        file(WRITE "${_root}/include/sodium.h" "/* fake */\n")
        file(WRITE "${_root}/include/sodium/version.h"
             "#define SODIUM_VERSION_STRING \"${version}\"\n")
        file(WRITE "${_root}/lib/libsodium.a" "")
        set(${out_args} "-DSODIUM_INCLUDE_DIR=${_root}/include"
                        "-DSODIUM_LIBRARY=${_root}/lib/libsodium.a" PARENT_SCOPE)
        set(${out_env} "" PARENT_SCOPE)
    else()
        file(WRITE "${_root}/pkgconfig/libsodium.pc"
             "prefix=/nonexistent\n"
             "includedir=\${prefix}/include\n"
             "libdir=\${prefix}/lib\n\n"
             "Name: libsodium\n"
             "Description: fake libsodium for the configure-time version test\n"
             "Version: ${version}\n"
             "Libs: -L\${libdir} -lsodium\n"
             "Cflags: -I\${includedir}\n")
        # Only the fake .pc may be visible: no PKG_CONFIG_PATH, no default
        # search path, and no <prefix>/lib/pkgconfig from CMAKE_PREFIX_PATH.
        set(${out_args} -DPKG_CONFIG_USE_CMAKE_PREFIX_PATH=OFF PARENT_SCOPE)
        set(${out_env} "${CMAKE_COMMAND}" -E env --unset=PKG_CONFIG_PATH
                       "PKG_CONFIG_LIBDIR=${_root}/pkgconfig" PARENT_SCOPE)
    endif()
endfunction()

# nkx_configure(<case> PASS|FAIL [REQUIRE <regex>] [FORBID <regex>]
#               [ENV <command prefix>...] [ARGS <cmake args>...])
# Regexes are matched against the whole configure output with runs of
# whitespace collapsed, because CMake wraps long warning/error messages.
function(nkx_configure case expect)
    cmake_parse_arguments(PARSE_ARGV 2 _c "" "REQUIRE;FORBID" "ENV;ARGS")
    execute_process(
        COMMAND ${_c_ENV} "${CMAKE_COMMAND}" -C "${_init_cache}"
                -S "${NKX_SOURCE_DIR}" -B "${NKX_WORK_DIR}/build-${case}"
                -G "${NKX_GENERATOR}" -DCMAKE_BUILD_TYPE=Release
                -DBUILD_TESTS=OFF -DENABLE_TLS_TRANSPORT=OFF ${_c_ARGS}
        RESULT_VARIABLE _rc
        OUTPUT_VARIABLE _out
        ERROR_VARIABLE _err)
    string(REGEX REPLACE "[ \t\r\n]+" " " _flat "${_out} ${_err}")

    # A plain string, not a list: the regexes themselves contain semicolons.
    set(_problems "")
    if(expect STREQUAL "FAIL" AND "${_rc}" STREQUAL "0")
        string(APPEND _problems " [configure succeeded, expected it to fail]")
    elseif(expect STREQUAL "PASS" AND NOT "${_rc}" STREQUAL "0")
        string(APPEND _problems " [configure failed (${_rc}), expected it to pass]")
    endif()
    if(DEFINED _c_REQUIRE AND NOT _flat MATCHES "${_c_REQUIRE}")
        string(APPEND _problems " [output lacks /${_c_REQUIRE}/]")
    endif()
    if(DEFINED _c_FORBID AND _flat MATCHES "${_c_FORBID}")
        string(APPEND _problems " [output contains /${_c_FORBID}/]")
    endif()

    if(NOT _problems STREQUAL "")
        message(STATUS "FAIL ${case}:${_problems}\n--- configure output ---\n${_out}\n${_err}\n------------------------")
        set_property(GLOBAL APPEND PROPERTY NKX_FAILED_CASES "${case}")
    else()
        message(STATUS "ok   ${case}")
    endif()
endfunction()

# --- liboqs -------------------------------------------------------------
nkx_fake_liboqs(OLD liboqs-0.11.0 "#define OQS_VERSION_TEXT \"0.11.0\"")
nkx_configure(liboqs-too-old FAIL
    REQUIRE "liboqs 0\\.11\\.0 .*is too old; liboqs >= 0\\.12\\.0 is required"
    ARGS -DENABLE_PQC=ON "-DLIBOQS_LIBRARY=${OLD_LIB}" "-DLIBOQS_INCLUDE_DIR=${OLD_INC}")

nkx_fake_liboqs(NOVER liboqs-unversioned "#define OQS_VERSION_MAJOR 0")
nkx_configure(liboqs-unknown-version FAIL
    REQUIRE "Cannot read OQS_VERSION_TEXT from .*liboqs >= 0\\.12\\.0 is required"
    ARGS -DENABLE_PQC=ON "-DLIBOQS_LIBRARY=${NOVER_LIB}" "-DLIBOQS_INCLUDE_DIR=${NOVER_INC}")

nkx_fake_liboqs(V15 liboqs-0.15.0 "#define OQS_VERSION_TEXT \"0.15.0\"")
nkx_configure(liboqs-before-pin PASS
    REQUIRE "liboqs 0\\.15\\.0 is older than 0\\.16\\.0"
    ARGS -DENABLE_PQC=ON "-DLIBOQS_LIBRARY=${V15_LIB}" "-DLIBOQS_INCLUDE_DIR=${V15_INC}")

nkx_fake_liboqs(V16 liboqs-0.16.0 "#define OQS_VERSION_TEXT \"0.16.0\"")
nkx_configure(liboqs-pinned PASS
    REQUIRE "liboqs version: 0\\.16\\.0"
    FORBID "is older than 0\\.16\\.0"
    ARGS -DENABLE_PQC=ON "-DLIBOQS_LIBRARY=${V16_LIB}" "-DLIBOQS_INCLUDE_DIR=${V16_INC}")

# --- libsodium ----------------------------------------------------------
nkx_fake_libsodium(OLD_SODIUM_ARGS OLD_SODIUM_ENV 1.0.12)
if(CMAKE_HOST_WIN32)
    set(_too_old_sodium "libsodium 1\\.0\\.12 .*is too old; libsodium >= 1\\.0\\.18 is required")
else()
    # FindPkgConfig prints pkg-config's own error, which names the version found.
    set(_too_old_sodium "libsodium.*1\\.0\\.12")
endif()
nkx_configure(libsodium-too-old FAIL
    REQUIRE "${_too_old_sodium}"
    ENV ${OLD_SODIUM_ENV}
    ARGS -DENABLE_PQC=OFF ${OLD_SODIUM_ARGS})

# Positive control: the same fake install at the minimum version is accepted,
# so the failure above comes from the version and not from the fake itself.
nkx_fake_libsodium(MIN_SODIUM_ARGS MIN_SODIUM_ENV 1.0.18)
nkx_configure(libsodium-minimum PASS
    ENV ${MIN_SODIUM_ENV}
    ARGS -DENABLE_PQC=OFF ${MIN_SODIUM_ARGS})

get_property(_failed GLOBAL PROPERTY NKX_FAILED_CASES)
if(_failed)
    message(FATAL_ERROR "dependency version checks failed: ${_failed}")
endif()
message(STATUS "all dependency version cases passed")
